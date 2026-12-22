# -*- coding: utf-8 -*-
"""管理后台数据层与运行时（MySQL / 内存双实现）。

设计要点：
- 读快照、批量写：鉴权与 CORS 从内存快照读取，后台线程定时刷新；
- 写后主动刷新：管理端写操作成功后立即重建快照；
- 降级优先：MySQL 不可用时保留最后有效快照，统计缓冲有上限，后台重试重连；
- 只存哈希：管理员密码 PBKDF2-HMAC-SHA256，业务密钥 SHA-256；
- 令牌不落日志：不做任何明文凭据输出。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import queue
import re
import secrets
import threading
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

try:  # PyMySQL 在无数据库模式下允许缺席（仅旧行为测试/极简部署）。
    import pymysql
    from pymysql.cursors import DictCursor
except Exception:  # pragma: no cover - 依赖缺失时的降级
    pymysql = None
    DictCursor = None

# =========================
# 常量与工具
# =========================
BUILTIN_CLIENT_NAME = "内置密钥（环境变量 TTS_API_KEY）"
BUILTIN_CLIENT_NOTE = "由 TTS_API_KEY 环境变量提供的内置密钥，只读"
ADMIN_COOKIE_NAME = "tts_admin"
ADMIN_SESSION_SECONDS = 12 * 3600
PBKDF2_ITERATIONS = 600_000
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_LOCK_SECONDS = 15 * 60
USAGE_RETENTION_DAYS = 180
EVENT_RETENTION_DAYS = 7
AUDIT_RETENTION_DAYS = 180
DEFAULT_USAGE_BUFFER_LIMIT = 10_000
DEFAULT_EVENT_BUFFER_LIMIT = 5_000
DEFAULT_FLUSH_INTERVAL_SECONDS = 10.0
DEFAULT_RETRY_INTERVAL_SECONDS = 30.0


class AdminError(Exception):
    status_code = 500
    code = "admin_error"

    def __init__(self, detail: str, *, code: str | None = None, status_code: int | None = None):
        super().__init__(detail)
        self.detail = str(detail)
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code


class BadRequestError(AdminError):
    status_code = 400
    code = "bad_request"


class AuthenticationError(AdminError):
    status_code = 401
    code = "unauthorized"


class NotFoundError(AdminError):
    status_code = 404
    code = "not_found"


class ConflictError(AdminError):
    status_code = 409
    code = "conflict"


class TooManyRequestsError(AdminError):
    status_code = 429
    code = "too_many_requests"


class UnavailableError(AdminError):
    status_code = 503
    code = "unavailable"


def utcnow() -> datetime:
    """当前 UTC 时间（naive，写入 MySQL DATETIME）。"""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utcnow_iso() -> str:
    return iso_utc(utcnow())


def iso_utc(value: Any) -> Any:
    """把 datetime/date/Decimal/嵌套结构转成可 JSON 序列化的值。"""
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: iso_utc(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [iso_utc(v) for v in value]
    # Decimal 在统计求和中可能出现
    try:
        from decimal import Decimal

        if isinstance(value, Decimal):
            return int(value) if value == value.to_integral_value() else float(value)
    except Exception:
        pass
    return value


def parse_iso_datetime(value: Any) -> datetime | None:
    """解析 ISO8601 时间为 naive UTC；空值返回 None；非法抛 ValueError。"""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def truncate(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    return text[:limit]


# ---- 密码与密钥 ----
def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${_b64e(salt)}${_b64e(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, raw_iters, salt_b64, digest_b64 = str(stored).split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(raw_iters)
        if iterations < 1 or iterations > 5_000_000:
            return False
        salt = _b64d(salt_b64)
        expected = _b64d(digest_b64)
    except Exception:
        return False
    try:
        actual = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, iterations)
    except Exception:
        return False
    return hmac.compare_digest(actual, expected)


def hash_api_key(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    """返回 (完整明文 key, key_prefix, key_hash)。明文只在创建响应中出现一次。"""
    plaintext = "tts_" + secrets.token_urlsafe(32)
    return plaintext, plaintext[:12], hash_api_key(plaintext)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---- CORS 来源规范化与匹配 ----
def canonical_origin(value: str) -> str | None:
    """规范化 `scheme://host[:port]`；非法返回 None。"""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text == "*" or "*" in text:
        return None
    if any(ch.isspace() for ch in text):
        return None
    try:
        parts = urlsplit(text)
    except Exception:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.netloc:
        return None
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not hostname:
        return None
    hostname = hostname.lower().rstrip(".")
    if not hostname or any(ch.isspace() for ch in hostname):
        return None
    if port in (80, 443) and ((port == 80 and scheme == "http") or (port == 443 and scheme == "https")):
        port = None
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    return f"{scheme}://{host_part}" + (f":{port}" if port is not None else "")


def _valid_wildcard_base(base: str) -> bool:
    if not base or "." not in base:
        return False
    labels = base.split(".")
    if any(not label for label in labels):
        return False
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    return all(label_re.match(label) for label in labels)


def normalize_cors_pattern(pattern: str) -> str:
    """校验并规范化放行网址模式；非法抛 BadRequestError。"""
    if not isinstance(pattern, str):
        raise BadRequestError("pattern 必须是字符串")
    text = pattern.strip()
    if not text:
        raise BadRequestError("pattern 不能为空")
    if text == "*":
        return "*"
    if len(text) > 255:
        raise BadRequestError("pattern 长度不能超过 255")
    if any(ch.isspace() for ch in text):
        raise BadRequestError("pattern 不能包含空白字符")
    try:
        parts = urlsplit(text)
    except Exception:
        raise BadRequestError("pattern 格式无效") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.netloc:
        raise BadRequestError("pattern 必须形如 https://host[:port] 或 https://*.example.com")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise BadRequestError("pattern 只允许 scheme://host[:port]，不能包含路径、查询或片段")
    if parts.username is not None or parts.password is not None:
        raise BadRequestError("pattern 不能包含用户信息")
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise BadRequestError("pattern 端口无效") from None
    if not hostname:
        raise BadRequestError("pattern 主机名无效")
    hostname = hostname.lower().rstrip(".")
    host_part = hostname
    if "*" in hostname:
        if not hostname.startswith("*.") or hostname.count("*") != 1:
            raise BadRequestError("通配只支持 https://*.example.com 形式")
        base = hostname[2:]
        if not _valid_wildcard_base(base):
            raise BadRequestError("通配域名无效")
        host_part = f"*.{base}"
    else:
        host_part = f"[{hostname}]" if ":" in hostname else hostname
        if not host_part:
            raise BadRequestError("pattern 主机名无效")
    if port in (80, 443) and ((port == 80 and scheme == "http") or (port == 443 and scheme == "https")):
        port = None
    return f"{scheme}://{host_part}" + (f":{port}" if port is not None else "")


def match_cors_origin(origin: str, patterns: list[str]) -> tuple[bool, str | None]:
    """按方案规则匹配 Origin；返回 (是否放行, 命中规则)。"""
    canonical = canonical_origin(origin)
    if canonical is None or not patterns:
        return False, None
    try:
        target = urlsplit(canonical)
        target_scheme = target.scheme
        target_host = (target.hostname or "").lower()
        target_port = target.port
    except Exception:
        return False, None

    for pattern in patterns or []:
        if not isinstance(pattern, str):
            continue
        if pattern.strip() == "*":
            return True, "*"
        try:
            normalized = normalize_cors_pattern(pattern)
        except Exception:
            continue
        parts = urlsplit(normalized)
        if parts.scheme != target_scheme:
            continue
        host_pattern = (parts.hostname or "").lower()
        try:
            port = parts.port
        except ValueError:
            continue
        if port != target_port:
            continue
        if host_pattern.startswith("*."):
            base = host_pattern[2:]
            if target_host.endswith("." + base) and len(target_host) > len(base) + 1:
                return True, pattern
        elif host_pattern == target_host:
            return True, pattern
    return False, None


def endpoint_group(path: str) -> str:
    if path == "/api/tts":
        return "rest"
    if path == "/ws/tts":
        return "ws"
    if path == "/v1" or path.startswith("/v1/"):
        return "v1"
    if path == "/api/voices" or path.startswith("/api/voices/"):
        return "voices"
    if path == "/api/auth":
        return "auth"
    return "other"


# =========================
# 配置
# =========================
def _env_text(*names: str, default: str = "") -> str:
    for name in names:
        value = os.environ.get(name)
        if value is not None and value.strip() != "":
            return value.strip()
    return default


def _env_secret(*names: str) -> str:
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    return ""


class AdminConfig:
    def __init__(
        self,
        *,
        db_host: str = "",
        db_port: int = 3306,
        db_user: str = "tts_admin",
        db_password: str = "",
        db_name: str = "tts_admin",
        db_pool_size: int = 5,
        db_connect_timeout: float = 3.0,
        admin_user: str = "",
        admin_password: str = "",
        cookie_secure: bool = False,
        events_enabled: bool = True,
        snapshot_ttl_seconds: float = 10.0,
        usage_buffer_limit: int = DEFAULT_USAGE_BUFFER_LIMIT,
        event_buffer_limit: int = DEFAULT_EVENT_BUFFER_LIMIT,
        flush_interval_seconds: float = DEFAULT_FLUSH_INTERVAL_SECONDS,
        retry_interval_seconds: float = DEFAULT_RETRY_INTERVAL_SECONDS,
    ):
        self.db_host = db_host
        self.db_port = db_port
        self.db_user = db_user
        self.db_password = db_password
        self.db_name = db_name
        self.db_pool_size = db_pool_size
        self.db_connect_timeout = db_connect_timeout
        self.admin_user = admin_user
        self.admin_password = admin_password
        self.cookie_secure = cookie_secure
        self.events_enabled = events_enabled
        self.snapshot_ttl_seconds = snapshot_ttl_seconds
        self.usage_buffer_limit = usage_buffer_limit
        self.event_buffer_limit = event_buffer_limit
        self.flush_interval_seconds = flush_interval_seconds
        self.retry_interval_seconds = retry_interval_seconds

    @property
    def enabled(self) -> bool:
        return bool(self.db_host)

    @classmethod
    def from_env(cls) -> "AdminConfig":
        def _int(name: str, aliases: tuple[str, ...], default: int) -> int:
            raw = _env_text(name, *aliases, default=str(default))
            try:
                value = int(raw)
                return value if value >= 1 else default
            except Exception:
                return default

        def _float(name: str, default: float) -> float:
            raw = _env_text(name, default=str(default))
            try:
                value = float(raw)
                return value if value >= 0 else default
            except Exception:
                return default

        def _bool(name: str, default: bool) -> bool:
            raw = _env_text(name, default="1" if default else "0").lower()
            return raw in ("1", "true", "yes", "on")

        return cls(
            db_host=_env_text("TTS_DB_HOST", "DB_HOST"),
            db_port=_int("TTS_DB_PORT", ("DB_PORT",), 3306),
            db_user=_env_text("TTS_DB_USER", "TTS_DB_USERNAME", "DB_USERNAME", "DB_USER", default="tts_admin"),
            db_password=_env_secret("TTS_DB_PASSWORD", "DB_PASSWORD"),
            db_name=_env_text("TTS_DB_NAME", "TTS_DB_DATABASE", "DB_DATABASE", "DB_NAME", default="tts_admin"),
            db_pool_size=_int("TTS_DB_POOL_SIZE", (), 5),
            db_connect_timeout=_float("TTS_DB_CONNECT_TIMEOUT", 3.0),
            admin_user=_env_text("TTS_ADMIN_USER"),
            admin_password=_env_secret("TTS_ADMIN_PASSWORD"),
            cookie_secure=_bool("TTS_ADMIN_COOKIE_SECURE", False),
            events_enabled=_bool("TTS_ADMIN_EVENTS_ENABLED", True),
            snapshot_ttl_seconds=_float("TTS_ADMIN_SNAPSHOT_TTL_SECONDS", 10.0) or 10.0,
            usage_buffer_limit=DEFAULT_USAGE_BUFFER_LIMIT,
            event_buffer_limit=DEFAULT_EVENT_BUFFER_LIMIT,
            flush_interval_seconds=DEFAULT_FLUSH_INTERVAL_SECONDS,
            retry_interval_seconds=DEFAULT_RETRY_INTERVAL_SECONDS,
        )


# =========================
# 数据库迁移
# =========================
MIGRATIONS: list[tuple[str, list[str]]] = [
    (
        "0001_admin_schema",
        [
            """
            CREATE TABLE IF NOT EXISTS admin_users (
              id             BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
              username       VARCHAR(64)  NOT NULL,
              password_hash  VARCHAR(255) NOT NULL,
              status         TINYINT      NOT NULL DEFAULT 1,
              last_login_at  DATETIME(3)  NULL,
              last_login_ip  VARCHAR(64)  NULL,
              created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
              updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
              UNIQUE KEY uk_admin_username (username)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
            """
            CREATE TABLE IF NOT EXISTS admin_sessions (
              id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
              user_id     BIGINT UNSIGNED NOT NULL,
              token_hash  CHAR(64)      NOT NULL,
              expires_at  DATETIME(3)   NOT NULL,
              ip          VARCHAR(64)   NULL,
              user_agent  VARCHAR(255)  NULL,
              created_at  DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
              UNIQUE KEY uk_session_token (token_hash),
              KEY idx_session_expires (expires_at),
              CONSTRAINT fk_session_user FOREIGN KEY (user_id) REFERENCES admin_users(id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
            """
            CREATE TABLE IF NOT EXISTS api_clients (
              id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
              name            VARCHAR(100) NOT NULL,
              note            VARCHAR(255) NOT NULL DEFAULT '',
              status          TINYINT      NOT NULL DEFAULT 1,
              is_builtin      TINYINT      NOT NULL DEFAULT 0,
              last_seen_at    DATETIME(3)  NULL,
              last_ip         VARCHAR(64)  NULL,
              last_origin     VARCHAR(255) NULL,
              last_user_agent VARCHAR(255) NULL,
              last_endpoint   VARCHAR(64)  NULL,
              created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
              updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
              UNIQUE KEY uk_client_name (name),
              KEY idx_client_last_seen (last_seen_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
            """
            CREATE TABLE IF NOT EXISTS api_keys (
              id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
              client_id    BIGINT UNSIGNED NOT NULL,
              label        VARCHAR(64)  NOT NULL DEFAULT '',
              key_prefix   VARCHAR(16)  NOT NULL,
              key_hash     CHAR(64)     NOT NULL,
              status       TINYINT      NOT NULL DEFAULT 1,
              expires_at   DATETIME(3)  NULL,
              last_used_at DATETIME(3)  NULL,
              created_at   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
              revoked_at   DATETIME(3)  NULL,
              UNIQUE KEY uk_key_hash (key_hash),
              KEY idx_key_client (client_id),
              CONSTRAINT fk_key_client FOREIGN KEY (client_id) REFERENCES api_clients(id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
            """
            CREATE TABLE IF NOT EXISTS cors_origins (
              id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
              pattern     VARCHAR(255) NOT NULL,
              note        VARCHAR(255) NOT NULL DEFAULT '',
              status      TINYINT      NOT NULL DEFAULT 1,
              created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
              updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
              UNIQUE KEY uk_cors_pattern (pattern)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
            """
            CREATE TABLE IF NOT EXISTS settings (
              k          VARCHAR(64)  PRIMARY KEY,
              v          VARCHAR(255) NOT NULL,
              updated_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
            """
            CREATE TABLE IF NOT EXISTS usage_daily (
              stat_date    DATE            NOT NULL,
              client_id    BIGINT UNSIGNED NOT NULL DEFAULT 0,
              endpoint     VARCHAR(32)     NOT NULL,
              engine       VARCHAR(16)     NOT NULL DEFAULT '',
              requests     BIGINT UNSIGNED NOT NULL DEFAULT 0,
              errors       BIGINT UNSIGNED NOT NULL DEFAULT 0,
              denied       BIGINT UNSIGNED NOT NULL DEFAULT 0,
              text_chars   BIGINT UNSIGNED NOT NULL DEFAULT 0,
              PRIMARY KEY (stat_date, client_id, endpoint, engine),
              KEY idx_usage_client (client_id, stat_date)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
            """
            CREATE TABLE IF NOT EXISTS request_events (
              id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
              created_at   DATETIME(3)  NOT NULL,
              request_id   VARCHAR(64)  NOT NULL DEFAULT '',
              client_id    BIGINT UNSIGNED NOT NULL DEFAULT 0,
              key_prefix   VARCHAR(16)  NOT NULL DEFAULT '',
              endpoint     VARCHAR(32)  NOT NULL,
              engine       VARCHAR(16)  NOT NULL DEFAULT '',
              status_code  SMALLINT     NOT NULL,
              duration_ms  INT UNSIGNED NOT NULL DEFAULT 0,
              text_chars   INT UNSIGNED NOT NULL DEFAULT 0,
              ip           VARCHAR(64)  NOT NULL DEFAULT '',
              origin       VARCHAR(255) NOT NULL DEFAULT '',
              user_agent   VARCHAR(255) NOT NULL DEFAULT '',
              auth_ok      TINYINT      NOT NULL DEFAULT 1,
              KEY idx_events_created (created_at),
              KEY idx_events_client (client_id, created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
              id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
              admin_id    BIGINT UNSIGNED NOT NULL,
              admin_name  VARCHAR(64)  NOT NULL,
              action      VARCHAR(64)  NOT NULL,
              target_type VARCHAR(32)  NOT NULL DEFAULT '',
              target_id   VARCHAR(64)  NOT NULL DEFAULT '',
              detail      JSON         NULL,
              ip          VARCHAR(64)  NOT NULL DEFAULT '',
              created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
              KEY idx_audit_created (created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
            """,
        ],
    )
]


# =========================
# MySQL 存储
# =========================
class MysqlStore:
    def __init__(self, config: AdminConfig):
        self.config = config
        self._pool: queue.Queue = queue.Queue(maxsize=max(1, config.db_pool_size))
        self._pool_lock = threading.Lock()
        self._created = 0

    # ---- 连接池 ----
    def _connect(self):
        if pymysql is None:
            raise UnavailableError("缺少 PyMySQL 依赖")
        timeout = float(self.config.db_connect_timeout or 3.0)
        return pymysql.connect(
            host=self.config.db_host,
            port=int(self.config.db_port),
            user=self.config.db_user,
            password=self.config.db_password,
            database=self.config.db_name,
            charset="utf8mb4",
            cursorclass=DictCursor,
            autocommit=False,
            init_command="SET time_zone = '+00:00'",
            connect_timeout=timeout,
            read_timeout=max(1.0, timeout),
            write_timeout=max(1.0, timeout),
        )

    def _borrow(self):
        try:
            conn = self._pool.get_nowait()
        except queue.Empty:
            with self._pool_lock:
                if self._created < max(1, self.config.db_pool_size):
                    self._created += 1
                    try:
                        return self._connect()
                    except Exception:
                        self._created -= 1
                        raise
            try:
                return self._pool.get(timeout=float(self.config.db_connect_timeout or 3.0))
            except queue.Empty:
                raise UnavailableError("数据库连接池繁忙")
        try:
            if getattr(conn, "open", True) is False:
                raise RuntimeError("closed connection")
            conn.ping(reconnect=False)
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            with self._pool_lock:
                self._created = max(0, self._created - 1)
            return self._borrow()
        return conn

    def _release(self, conn, broken: bool = False):
        if broken or conn is None:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            with self._pool_lock:
                self._created = max(0, self._created - 1)
            return
        try:
            self._pool.put_nowait(conn)
        except queue.Full:
            try:
                conn.close()
            except Exception:
                pass
            with self._pool_lock:
                self._created = max(0, self._created - 1)

    # 显式上下文管理器负责提交 / 回滚与连接回收。
    class _ConnCtx:
        def __init__(self, store: "MysqlStore"):
            self.store = store
            self.conn = None
            self.broken = False

        def __enter__(self):
            self.conn = self.store._borrow()
            return self.conn

        def __exit__(self, exc_type, exc, tb):
            if exc_type is not None:
                try:
                    self.conn.rollback()
                except Exception:
                    self.broken = True
                if pymysql is not None and isinstance(
                    exc, (pymysql.err.OperationalError, pymysql.err.InterfaceError)
                ):
                    self.broken = True
            else:
                try:
                    self.conn.commit()
                except Exception:
                    self.broken = True
                    self.store._release(self.conn, broken=True)
                    raise
            self.store._release(self.conn, broken=self.broken)
            return False

    def _db(self, *, write: bool = False):
        return self._ConnCtx(self)

    # ---- 基础 ----
    def ping(self) -> bool:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 AS ok")
                cur.fetchone()
        return True

    def ensure_schema(self) -> None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                      version     VARCHAR(32) PRIMARY KEY,
                      applied_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                    """
                )
                conn.commit()
                cur.execute("SELECT version FROM schema_migrations")
                applied = {row["version"] for row in cur.fetchall()}
                for version, statements in MIGRATIONS:
                    if version in applied:
                        continue
                    for stmt in statements:
                        cur.execute(stmt.strip())
                    try:
                        cur.execute(
                            "INSERT INTO schema_migrations (version) VALUES (%s)",
                            (version,),
                        )
                    except Exception as exc:
                        if pymysql is not None and isinstance(exc, pymysql.err.IntegrityError):
                            pass
                        else:
                            raise
                    conn.commit()

    # ---- 快照数据 ----
    def load_snapshot_data(self) -> dict:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, name, note, status, is_builtin, last_seen_at, last_ip, "
                    "last_origin, last_user_agent, last_endpoint, created_at, updated_at FROM api_clients"
                )
                clients = list(cur.fetchall())
                cur.execute(
                    "SELECT id, client_id, label, key_prefix, key_hash, status, expires_at, "
                    "last_used_at, created_at, revoked_at FROM api_keys"
                )
                keys = list(cur.fetchall())
                cur.execute("SELECT id, pattern, note, status, created_at, updated_at FROM cors_origins ORDER BY id")
                cors_rows = list(cur.fetchall())
                cur.execute("SELECT k, v FROM settings")
                settings = {row["k"]: row["v"] for row in cur.fetchall()}
                cur.execute("SELECT COUNT(*) AS n FROM admin_users")
                admin_count = int(cur.fetchone()["n"] or 0)
        return {
            "clients": clients,
            "keys": keys,
            "cors_origins": cors_rows,
            "settings": settings,
            "admin_count": admin_count,
        }

    def count_admin_users(self) -> int:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM admin_users")
                return int(cur.fetchone()["n"] or 0)

    def create_admin_user(self, username: str, password_hash: str) -> int:
        with self._db() as conn:
            with conn.cursor() as cur:
                try:
                    cur.execute(
                        "INSERT INTO admin_users (username, password_hash, status) VALUES (%s, %s, 1)",
                        (username, password_hash),
                    )
                except Exception as exc:
                    if pymysql is not None and isinstance(exc, pymysql.err.IntegrityError):
                        raise ConflictError("管理员用户名已存在") from exc
                    raise
                return int(cur.lastrowid)

    def get_admin_by_username(self, username: str) -> dict | None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, username, password_hash, status, last_login_at, last_login_ip "
                    "FROM admin_users WHERE username = %s",
                    (username,),
                )
                return cur.fetchone()

    def update_admin_login(self, admin_id: int, ts: datetime, ip: str) -> None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE admin_users SET last_login_at = %s, last_login_ip = %s WHERE id = %s",
                    (ts, truncate(ip, 64), admin_id),
                )

    def create_session(
        self, user_id: int, token_hash: str, expires_at: datetime, ip: str, user_agent: str
    ) -> int:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO admin_sessions (user_id, token_hash, expires_at, ip, user_agent) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (user_id, token_hash, expires_at, truncate(ip, 64), truncate(user_agent, 255)),
                )
                return int(cur.lastrowid)

    def get_session(self, token_hash: str, now: datetime) -> dict | None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT s.id AS session_id, s.user_id, s.expires_at, u.username, u.status "
                    "FROM admin_sessions s JOIN admin_users u ON u.id = s.user_id "
                    "WHERE s.token_hash = %s AND s.expires_at > %s AND u.status = 1",
                    (token_hash, now),
                )
                return cur.fetchone()

    def delete_session(self, token_hash: str) -> None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM admin_sessions WHERE token_hash = %s", (token_hash,))

    def delete_expired_sessions(self, now: datetime) -> int:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM admin_sessions WHERE expires_at <= %s LIMIT 5000", (now,))
                return int(cur.rowcount or 0)

    # ---- 业务方 ----
    def get_builtin_client(self) -> dict | None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, name, note, status, is_builtin, created_at, updated_at "
                    "FROM api_clients WHERE is_builtin = 1 ORDER BY id LIMIT 1"
                )
                return cur.fetchone()

    def get_client(self, client_id: int) -> dict | None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, name, note, status, is_builtin, last_seen_at, last_ip, "
                    "last_origin, last_user_agent, last_endpoint, created_at, updated_at "
                    "FROM api_clients WHERE id = %s",
                    (client_id,),
                )
                return cur.fetchone()

    def create_client(self, name: str, note: str, is_builtin: int = 0) -> int:
        with self._db() as conn:
            with conn.cursor() as cur:
                try:
                    cur.execute(
                        "INSERT INTO api_clients (name, note, status, is_builtin) VALUES (%s, %s, 1, %s)",
                        (name, note, 1 if is_builtin else 0),
                    )
                except Exception as exc:
                    if pymysql is not None and isinstance(exc, pymysql.err.IntegrityError):
                        raise ConflictError("业务方名称已存在") from exc
                    raise
                return int(cur.lastrowid)

    def update_client(self, client_id: int, fields: dict) -> None:
        allowed = {"name", "note", "status"}
        sets = []
        params: list[Any] = []
        for key in ("name", "note", "status"):
            if key in fields and fields[key] is not None:
                sets.append(f"`{key}` = %s")
                params.append(fields[key])
        if not sets:
            return
        params.append(client_id)
        with self._db() as conn:
            with conn.cursor() as cur:
                try:
                    cur.execute(
                        f"UPDATE api_clients SET {', '.join(sets)} WHERE id = %s", params
                    )
                except Exception as exc:
                    if pymysql is not None and isinstance(exc, pymysql.err.IntegrityError):
                        raise ConflictError("业务方名称已存在") from exc
                    raise
                if cur.rowcount == 0:
                    raise NotFoundError("业务方不存在")

    def list_clients(
        self,
        query_text: str,
        status: int | None,
        page: int,
        page_size: int,
        today: date,
        week_start: date,
    ) -> tuple[list[dict], int]:
        where = []
        params: list[Any] = []
        if query_text:
            escaped = (
                query_text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            )
            like = f"%{escaped}%"
            where.append("(c.name LIKE %s OR c.note LIKE %s)")
            params.extend([like, like])
        if status is not None:
            where.append("c.status = %s")
            params.append(int(status))
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT COUNT(*) AS n FROM api_clients c{where_sql}", params)
                total = int(cur.fetchone()["n"] or 0)
                offset = (page - 1) * page_size
                params2 = params + [today, week_start, today, page_size, offset]
                cur.execute(
                    f"""
                    SELECT c.id, c.name, c.note, c.status, c.is_builtin,
                           c.last_seen_at, c.last_ip, c.last_origin, c.last_user_agent,
                           c.last_endpoint, c.created_at, c.updated_at,
                           (SELECT COUNT(*) FROM api_keys k WHERE k.client_id = c.id) AS key_count,
                           (SELECT COUNT(*) FROM api_keys k WHERE k.client_id = c.id AND k.status = 1
                              AND (k.expires_at IS NULL OR k.expires_at > UTC_TIMESTAMP(3))) AS active_key_count,
                           COALESCE((SELECT SUM(u.requests) FROM usage_daily u
                                     WHERE u.client_id = c.id AND u.stat_date = %s), 0) AS today_requests,
                           COALESCE((SELECT SUM(u.requests) FROM usage_daily u
                                     WHERE u.client_id = c.id AND u.stat_date >= %s AND u.stat_date <= %s), 0) AS requests_7d
                    FROM api_clients c{where_sql}
                    ORDER BY c.is_builtin DESC, c.id ASC
                    LIMIT %s OFFSET %s
                    """,
                    params2,
                )
                rows = list(cur.fetchall())
        for row in rows:
            row["key_count"] = int(row.get("key_count") or 0)
            row["active_key_count"] = int(row.get("active_key_count") or 0)
            row["today_requests"] = int(row.get("today_requests") or 0)
            row["requests_7d"] = int(row.get("requests_7d") or 0)
        return rows, total

    def client_usage(self, client_id: int, start: date, end: date) -> dict:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT stat_date, SUM(requests) AS requests, SUM(errors) AS errors, "
                    "SUM(denied) AS denied, SUM(text_chars) AS text_chars "
                    "FROM usage_daily WHERE client_id = %s AND stat_date BETWEEN %s AND %s "
                    "GROUP BY stat_date ORDER BY stat_date",
                    (client_id, start, end),
                )
                daily = list(cur.fetchall())
                cur.execute(
                    "SELECT endpoint, SUM(requests) AS requests, SUM(errors) AS errors, "
                    "SUM(denied) AS denied, SUM(text_chars) AS text_chars "
                    "FROM usage_daily WHERE client_id = %s AND stat_date BETWEEN %s AND %s "
                    "GROUP BY endpoint ORDER BY requests DESC, endpoint ASC",
                    (client_id, start, end),
                )
                by_endpoint = list(cur.fetchall())
                cur.execute(
                    "SELECT engine, SUM(requests) AS requests, SUM(errors) AS errors, "
                    "SUM(denied) AS denied, SUM(text_chars) AS text_chars "
                    "FROM usage_daily WHERE client_id = %s AND stat_date BETWEEN %s AND %s "
                    "GROUP BY engine ORDER BY requests DESC, engine ASC",
                    (client_id, start, end),
                )
                by_engine = list(cur.fetchall())
        def _conv(rows):
            out = []
            for row in rows:
                item = dict(row)
                for field in ("requests", "errors", "denied", "text_chars"):
                    if field in item:
                        item[field] = int(item[field] or 0)
                out.append(item)
            return out
        return {
            "daily": _conv(daily),
            "by_endpoint": _conv(by_endpoint),
            "by_engine": _conv(by_engine),
        }

    # ---- 密钥 ----
    def create_key(
        self,
        client_id: int,
        label: str,
        key_prefix: str,
        key_hash: str,
        expires_at: datetime | None,
    ) -> int:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO api_keys (client_id, label, key_prefix, key_hash, status, expires_at) "
                    "VALUES (%s, %s, %s, %s, 1, %s)",
                    (client_id, label, key_prefix, key_hash, expires_at),
                )
                return int(cur.lastrowid)

    def get_key(self, key_id: int) -> dict | None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, client_id, label, key_prefix, status, expires_at, last_used_at, "
                    "created_at, revoked_at FROM api_keys WHERE id = %s",
                    (key_id,),
                )
                return cur.fetchone()

    def list_keys(self, client_id: int) -> list[dict]:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, client_id, label, key_prefix, status, expires_at, last_used_at, "
                    "created_at, revoked_at FROM api_keys WHERE client_id = %s ORDER BY id DESC",
                    (client_id,),
                )
                return list(cur.fetchall())

    def revoke_key(self, key_id: int, ts: datetime) -> dict:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, client_id, label, key_prefix, status, expires_at, last_used_at, "
                    "created_at, revoked_at FROM api_keys WHERE id = %s FOR UPDATE",
                    (key_id,),
                )
                row = cur.fetchone()
                if not row:
                    raise NotFoundError("密钥不存在")
                if int(row["status"]) != 0:
                    cur.execute(
                        "UPDATE api_keys SET status = 0, revoked_at = %s WHERE id = %s",
                        (ts, key_id),
                    )
                    row["status"] = 0
                    row["revoked_at"] = ts
                return row

    # ---- 放行网址 ----
    def list_cors_origins(self) -> list[dict]:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, pattern, note, status, created_at, updated_at FROM cors_origins ORDER BY id"
                )
                return list(cur.fetchall())

    def get_cors_origin(self, origin_id: int) -> dict | None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, pattern, note, status, created_at, updated_at FROM cors_origins WHERE id = %s",
                    (origin_id,),
                )
                return cur.fetchone()

    def create_cors_origin(self, pattern: str, note: str) -> int:
        with self._db() as conn:
            with conn.cursor() as cur:
                try:
                    cur.execute(
                        "INSERT INTO cors_origins (pattern, note, status) VALUES (%s, %s, 1)",
                        (pattern, note),
                    )
                except Exception as exc:
                    if pymysql is not None and isinstance(exc, pymysql.err.IntegrityError):
                        raise ConflictError("该放行网址已存在") from exc
                    raise
                return int(cur.lastrowid)

    def update_cors_origin(self, origin_id: int, fields: dict) -> None:
        sets = []
        params: list[Any] = []
        for key in ("pattern", "note", "status"):
            if key in fields and fields[key] is not None:
                sets.append(f"`{key}` = %s")
                params.append(fields[key])
        if not sets:
            return
        params.append(origin_id)
        with self._db() as conn:
            with conn.cursor() as cur:
                try:
                    cur.execute(
                        f"UPDATE cors_origins SET {', '.join(sets)} WHERE id = %s", params
                    )
                except Exception as exc:
                    if pymysql is not None and isinstance(exc, pymysql.err.IntegrityError):
                        raise ConflictError("该放行网址已存在") from exc
                    raise
                if cur.rowcount == 0:
                    raise NotFoundError("放行网址不存在")

    def delete_cors_origin(self, origin_id: int) -> None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM cors_origins WHERE id = %s", (origin_id,))
                if cur.rowcount == 0:
                    raise NotFoundError("放行网址不存在")

    def get_settings(self) -> dict:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT k, v FROM settings")
                return {row["k"]: row["v"] for row in cur.fetchall()}

    def set_setting(self, key: str, value: str) -> None:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO settings (k, v) VALUES (%s, %s) "
                    "ON DUPLICATE KEY UPDATE v = VALUES(v)",
                    (key, value),
                )

    # ---- 概览 ----
    def overview_aggregates(
        self,
        start_date: date,
        end_date: date,
        today: date,
        online_since: datetime,
        top_limit: int = 5,
    ) -> dict:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) AS total, COALESCE(SUM(status = 1), 0) AS active FROM api_clients"
                )
                crow = cur.fetchone()
                clients_total = int(crow["total"] or 0)
                clients_active = int(crow["active"] or 0)
                cur.execute(
                    "SELECT COUNT(*) AS n FROM api_clients WHERE last_seen_at IS NOT NULL AND last_seen_at >= %s",
                    (online_since,),
                )
                online_clients = int(cur.fetchone()["n"] or 0)
                cur.execute(
                    "SELECT COUNT(DISTINCT client_id) AS n FROM usage_daily "
                    "WHERE stat_date = %s AND client_id > 0 AND requests > 0",
                    (today,),
                )
                today_active_clients = int(cur.fetchone()["n"] or 0)
                cur.execute(
                    "SELECT COALESCE(SUM(requests),0) AS requests, COALESCE(SUM(errors),0) AS errors, "
                    "COALESCE(SUM(denied),0) AS denied, COALESCE(SUM(text_chars),0) AS text_chars "
                    "FROM usage_daily WHERE stat_date = %s",
                    (today,),
                )
                today_totals = cur.fetchone()
                cur.execute(
                    "SELECT COALESCE(SUM(requests),0) AS requests, COALESCE(SUM(errors),0) AS errors, "
                    "COALESCE(SUM(denied),0) AS denied, COALESCE(SUM(text_chars),0) AS text_chars "
                    "FROM usage_daily WHERE stat_date = %s AND client_id = 0",
                    (today,),
                )
                anon_today = cur.fetchone()
                cur.execute(
                    "SELECT stat_date, SUM(requests) AS requests, SUM(errors) AS errors, "
                    "SUM(denied) AS denied, SUM(text_chars) AS text_chars "
                    "FROM usage_daily WHERE stat_date BETWEEN %s AND %s GROUP BY stat_date ORDER BY stat_date",
                    (start_date, end_date),
                )
                trend = list(cur.fetchall())
                cur.execute(
                    "SELECT u.client_id, c.name, SUM(u.requests) AS requests, SUM(u.errors) AS errors, "
                    "SUM(u.text_chars) AS text_chars FROM usage_daily u "
                    "JOIN api_clients c ON c.id = u.client_id "
                    "WHERE u.stat_date BETWEEN %s AND %s AND u.client_id > 0 "
                    "GROUP BY u.client_id, c.name ORDER BY requests DESC, u.client_id ASC LIMIT %s",
                    (start_date, end_date, top_limit),
                )
                top_clients = list(cur.fetchall())
                cur.execute(
                    "SELECT engine, SUM(requests) AS requests, SUM(errors) AS errors, "
                    "SUM(denied) AS denied, SUM(text_chars) AS text_chars "
                    "FROM usage_daily WHERE stat_date BETWEEN %s AND %s "
                    "GROUP BY engine ORDER BY requests DESC, engine ASC",
                    (start_date, end_date),
                )
                by_engine = list(cur.fetchall())
                cur.execute(
                    "SELECT endpoint, SUM(requests) AS requests, SUM(errors) AS errors, "
                    "SUM(denied) AS denied, SUM(text_chars) AS text_chars "
                    "FROM usage_daily WHERE stat_date BETWEEN %s AND %s "
                    "GROUP BY endpoint ORDER BY requests DESC, endpoint ASC",
                    (start_date, end_date),
                )
                by_endpoint = list(cur.fetchall())

        def _conv_tot(row):
            return {k: int(row.get(k) or 0) for k in ("requests", "errors", "denied", "text_chars")}

        def _conv_rows(rows, keys=("client_id", "requests", "errors", "denied", "text_chars")):
            out = []
            for row in rows:
                item = dict(row)
                if "name" in item and item.get("engine") is None:
                    pass
                for k in keys:
                    if k in item and item[k] is not None and k not in ("name",):
                        try:
                            item[k] = int(item[k])
                        except Exception:
                            pass
                out.append(item)
            return out

        return {
            "clients_total": clients_total,
            "clients_active": clients_active,
            "online_clients": online_clients,
            "today_active_clients": today_active_clients,
            "today": _conv_tot(today_totals),
            "anonymous_today": _conv_tot(anon_today),
            "trend": _conv_rows(trend, ("requests", "errors", "denied", "text_chars")),
            "top_clients": _conv_rows(top_clients, ("client_id", "requests", "errors", "text_chars")),
            "by_engine": _conv_rows(by_engine, ("requests", "errors", "denied", "text_chars")),
            "by_endpoint": _conv_rows(by_endpoint, ("requests", "errors", "denied", "text_chars")),
        }

    # ---- 日志 / 审计 ----
    def add_audit_log(
        self,
        admin_id: int,
        admin_name: str,
        action: str,
        target_type: str,
        target_id: str,
        detail: Any,
        ip: str,
    ) -> None:
        payload = None if detail is None else json.dumps(detail, ensure_ascii=False)
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO audit_logs (admin_id, admin_name, action, target_type, target_id, detail, ip) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (
                        int(admin_id or 0),
                        truncate(admin_name, 64),
                        truncate(action, 64),
                        truncate(target_type, 32),
                        truncate(target_id, 64),
                        payload,
                        truncate(ip, 64),
                    ),
                )

    def list_audit_logs(self, page: int, page_size: int) -> tuple[list[dict], int]:
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM audit_logs")
                total = int(cur.fetchone()["n"] or 0)
                cur.execute(
                    "SELECT id, admin_id, admin_name, action, target_type, target_id, detail, ip, created_at "
                    "FROM audit_logs ORDER BY id DESC LIMIT %s OFFSET %s",
                    (page_size, (page - 1) * page_size),
                )
                rows = list(cur.fetchall())
        for row in rows:
            if isinstance(row.get("detail"), str):
                try:
                    row["detail"] = json.loads(row["detail"])
                except Exception:
                    pass
        return rows, total

    def list_request_events(
        self,
        client_id: int | None,
        status_class: str | None,
        from_dt: datetime | None,
        to_dt: datetime | None,
        page: int,
        page_size: int,
    ) -> tuple[list[dict], int]:
        where = []
        params: list[Any] = []
        if client_id is not None:
            where.append("client_id = %s")
            params.append(int(client_id))
        if status_class:
            sc = status_class.strip().lower()
            m = re.fullmatch(r"([1-5])xx", sc)
            if m:
                start = int(m.group(1)) * 100
                where.append("status_code >= %s AND status_code < %s")
                params.extend([start, start + 100])
            elif sc.isdigit():
                where.append("status_code = %s")
                params.append(int(sc))
            elif sc in ("denied", "401/403"):
                where.append("status_code IN (401, 403)")
            elif sc in ("error", "errors"):
                where.append("status_code >= 500")
            else:
                raise BadRequestError("无效的 status_class")
        if from_dt is not None:
            where.append("created_at >= %s")
            params.append(from_dt)
        if to_dt is not None:
            where.append("created_at <= %s")
            params.append(to_dt)
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        with self._db() as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT COUNT(*) AS n FROM request_events{where_sql}", params)
                total = int(cur.fetchone()["n"] or 0)
                cur.execute(
                    f"SELECT id, created_at, request_id, client_id, key_prefix, endpoint, engine, "
                    f"status_code, duration_ms, text_chars, ip, origin, user_agent, auth_ok "
                    f"FROM request_events{where_sql} ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s",
                    params + [page_size, (page - 1) * page_size],
                )
                rows = list(cur.fetchall())
        return rows, total

    # ---- 批量落库 ----
    def flush_batch(
        self,
        usage_rows: list[tuple],
        events: list[dict],
        activities: list[dict],
        key_updates: list[tuple[datetime, int]],
    ) -> None:
        with self._db() as conn:
            with conn.cursor() as cur:
                if usage_rows:
                    cur.executemany(
                        """
                        INSERT INTO usage_daily
                          (stat_date, client_id, endpoint, engine, requests, errors, denied, text_chars)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON DUPLICATE KEY UPDATE
                          requests = requests + VALUES(requests),
                          errors = errors + VALUES(errors),
                          denied = denied + VALUES(denied),
                          text_chars = text_chars + VALUES(text_chars)
                        """,
                        usage_rows,
                    )
                if events:
                    cur.executemany(
                        """
                        INSERT INTO request_events
                          (created_at, request_id, client_id, key_prefix, endpoint, engine,
                           status_code, duration_ms, text_chars, ip, origin, user_agent, auth_ok)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        [
                            (
                                ev["created_at"],
                                ev["request_id"],
                                int(ev["client_id"]),
                                ev["key_prefix"],
                                ev["endpoint"],
                                ev["engine"],
                                int(ev["status_code"]),
                                int(ev["duration_ms"]),
                                int(ev["text_chars"]),
                                ev["ip"],
                                ev["origin"],
                                ev["user_agent"],
                                int(ev["auth_ok"]),
                            )
                            for ev in events
                        ],
                    )
                if activities:
                    for act in activities:
                        cur.execute(
                            "UPDATE api_clients SET last_seen_at = %s, last_ip = %s, last_origin = %s, "
                            "last_user_agent = %s, last_endpoint = %s WHERE id = %s",
                            (
                                act["last_seen_at"],
                                act["last_ip"],
                                act["last_origin"],
                                act["last_user_agent"],
                                act["last_endpoint"],
                                int(act["client_id"]),
                            ),
                        )
                if key_updates:
                    cur.executemany(
                        "UPDATE api_keys SET last_used_at = GREATEST("
                        "COALESCE(last_used_at, %s), %s) WHERE id = %s",
                        [(ts, ts, int(key_id)) for ts, key_id in key_updates],
                    )

    # ---- 清理 ----
    def cleanup_old_data(self, now: datetime) -> dict:
        usage_cutoff = now.date() - timedelta(days=USAGE_RETENTION_DAYS)
        event_cutoff = now - timedelta(days=EVENT_RETENTION_DAYS)
        audit_cutoff = now - timedelta(days=AUDIT_RETENTION_DAYS)
        deleted = {"usage": 0, "events": 0, "audits": 0, "sessions": 0}
        with self._db() as conn:
            with conn.cursor() as cur:
                for key, sql, param in (
                    ("usage", "DELETE FROM usage_daily WHERE stat_date < %s LIMIT 5000", usage_cutoff),
                    ("events", "DELETE FROM request_events WHERE created_at < %s LIMIT 5000", event_cutoff),
                    ("audits", "DELETE FROM audit_logs WHERE created_at < %s LIMIT 5000", audit_cutoff),
                    ("sessions", "DELETE FROM admin_sessions WHERE expires_at <= %s LIMIT 5000", now),
                ):
                    # 限量循环，避免单次清理长时间锁表
                    for _ in range(20):
                        cur.execute(sql, (param,))
                        count = int(cur.rowcount or 0)
                        deleted[key] += count
                        if count < 5000:
                            break
        return deleted


# =========================
# 内存存储（测试 / 无 MySQL 环境）
# =========================
class MemoryStore:
    """与 MysqlStore 同接口的内存实现，不依赖任何数据库。"""

    def __init__(self, config: AdminConfig | None = None):
        self.config = config or AdminConfig()
        self._lock = threading.RLock()
        self.clients: dict[int, dict] = {}
        self.keys: dict[int, dict] = {}
        self.cors: dict[int, dict] = {}
        self.settings: dict[str, str] = {}
        self.admin_users: dict[int, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.audit_logs: list[dict] = []
        self.request_events: list[dict] = []
        self.usage: dict[tuple, dict] = {}
        self._seq = {
            "clients": 0,
            "keys": 0,
            "cors": 0,
            "admin": 0,
            "sessions": 0,
            "audit": 0,
            "events": 0,
        }

    def _next(self, name: str) -> int:
        self._seq[name] += 1
        return self._seq[name]

    def ensure_schema(self) -> None:
        return None

    def ping(self) -> bool:
        return True

    def _now(self) -> datetime:
        return utcnow()

    def load_snapshot_data(self) -> dict:
        with self._lock:
            return {
                "clients": [dict(v) for v in self.clients.values()],
                "keys": [dict(v) for v in self.keys.values()],
                "cors_origins": [dict(v) for v in self.cors.values()],
                "settings": dict(self.settings),
                "admin_count": len(self.admin_users),
            }

    def count_admin_users(self) -> int:
        with self._lock:
            return len(self.admin_users)

    def create_admin_user(self, username: str, password_hash: str) -> int:
        with self._lock:
            if any(u["username"] == username for u in self.admin_users.values()):
                raise ConflictError("管理员用户名已存在")
            uid = self._next("admin")
            now = self._now()
            self.admin_users[uid] = {
                "id": uid,
                "username": username,
                "password_hash": password_hash,
                "status": 1,
                "last_login_at": None,
                "last_login_ip": None,
                "created_at": now,
                "updated_at": now,
            }
            return uid

    def get_admin_by_username(self, username: str) -> dict | None:
        with self._lock:
            for user in self.admin_users.values():
                if user["username"] == username:
                    return dict(user)
            return None

    def update_admin_login(self, admin_id: int, ts: datetime, ip: str) -> None:
        with self._lock:
            user = self.admin_users.get(admin_id)
            if user:
                user["last_login_at"] = ts
                user["last_login_ip"] = truncate(ip, 64)

    def create_session(
        self, user_id: int, token_hash: str, expires_at: datetime, ip: str, user_agent: str
    ) -> int:
        with self._lock:
            sid = self._next("sessions")
            self.sessions[token_hash] = {
                "id": sid,
                "user_id": user_id,
                "token_hash": token_hash,
                "expires_at": expires_at,
                "ip": truncate(ip, 64),
                "user_agent": truncate(user_agent, 255),
                "created_at": self._now(),
            }
            return sid

    def get_session(self, token_hash: str, now: datetime) -> dict | None:
        with self._lock:
            session = self.sessions.get(token_hash)
            if not session or session["expires_at"] <= now:
                return None
            user = self.admin_users.get(session["user_id"])
            if not user or int(user["status"]) != 1:
                return None
            return {
                "session_id": session["id"],
                "user_id": user["id"],
                "expires_at": session["expires_at"],
                "username": user["username"],
                "status": user["status"],
            }

    def delete_session(self, token_hash: str) -> None:
        with self._lock:
            self.sessions.pop(token_hash, None)

    def delete_expired_sessions(self, now: datetime) -> int:
        with self._lock:
            expired = [k for k, v in self.sessions.items() if v["expires_at"] <= now]
            for key in expired:
                self.sessions.pop(key, None)
            return len(expired)

    def get_builtin_client(self) -> dict | None:
        with self._lock:
            for client in self.clients.values():
                if int(client.get("is_builtin") or 0) == 1:
                    return dict(client)
            return None

    def get_client(self, client_id: int) -> dict | None:
        with self._lock:
            client = self.clients.get(int(client_id))
            return dict(client) if client else None

    def create_client(self, name: str, note: str, is_builtin: int = 0) -> int:
        with self._lock:
            if any(c["name"] == name for c in self.clients.values()):
                raise ConflictError("业务方名称已存在")
            cid = self._next("clients")
            now = self._now()
            self.clients[cid] = {
                "id": cid,
                "name": name,
                "note": note,
                "status": 1,
                "is_builtin": 1 if is_builtin else 0,
                "last_seen_at": None,
                "last_ip": None,
                "last_origin": None,
                "last_user_agent": None,
                "last_endpoint": None,
                "created_at": now,
                "updated_at": now,
            }
            return cid

    def update_client(self, client_id: int, fields: dict) -> None:
        with self._lock:
            client = self.clients.get(int(client_id))
            if not client:
                raise NotFoundError("业务方不存在")
            new_name = fields.get("name", client["name"])
            if new_name != client["name"] and any(
                c["name"] == new_name and c["id"] != client["id"] for c in self.clients.values()
            ):
                raise ConflictError("业务方名称已存在")
            for key in ("name", "note", "status"):
                if key in fields and fields[key] is not None:
                    client[key] = fields[key]
            client["updated_at"] = self._now()

    def list_clients(
        self,
        query_text: str,
        status: int | None,
        page: int,
        page_size: int,
        today: date,
        week_start: date,
    ) -> tuple[list[dict], int]:
        with self._lock:
            q = (query_text or "").lower()
            items = []
            for client in self.clients.values():
                if status is not None and int(client["status"]) != int(status):
                    continue
                if q and q not in client["name"].lower() and q not in (client["note"] or "").lower():
                    continue
                item = dict(client)
                keys = [k for k in self.keys.values() if k["client_id"] == client["id"]]
                now = self._now()
                item["key_count"] = len(keys)
                item["active_key_count"] = sum(
                    1
                    for k in keys
                    if int(k["status"]) == 1
                    and (k["expires_at"] is None or k["expires_at"] > now)
                )

                def _sum_requests(start: date | None, end: date | None) -> int:
                    total = 0
                    for row in self.usage.values():
                        if row["client_id"] != client["id"]:
                            continue
                        if start is not None and row["stat_date"] < start:
                            continue
                        if end is not None and row["stat_date"] > end:
                            continue
                        total += int(row["requests"])
                    return total

                item["today_requests"] = _sum_requests(today, today)
                item["requests_7d"] = _sum_requests(week_start, today)
                items.append(item)
            items.sort(key=lambda x: (-int(x["is_builtin"]), x["id"]))
            total = len(items)
            start = (page - 1) * page_size
            return items[start : start + page_size], total

    def client_usage(self, client_id: int, start: date, end: date) -> dict:
        with self._lock:
            rows = [
                r
                for r in self.usage.values()
                if r["client_id"] == int(client_id) and start <= r["stat_date"] <= end
            ]

        def _agg(key_field: str):
            agg: dict[Any, dict] = {}
            for row in rows:
                key = row[key_field]
                bucket = agg.setdefault(
                    key,
                    {
                        key_field: key,
                        "requests": 0,
                        "errors": 0,
                        "denied": 0,
                        "text_chars": 0,
                    },
                )
                for f in ("requests", "errors", "denied", "text_chars"):
                    bucket[f] += int(row[f])
            result = list(agg.values())
            result.sort(key=lambda x: (-x["requests"], str(x[key_field])))
            return result

        daily = _agg("stat_date")
        daily.sort(key=lambda x: x["stat_date"])
        return {
            "daily": daily,
            "by_endpoint": _agg("endpoint"),
            "by_engine": _agg("engine"),
        }

    def create_key(
        self,
        client_id: int,
        label: str,
        key_prefix: str,
        key_hash: str,
        expires_at: datetime | None,
    ) -> int:
        with self._lock:
            if client_id not in self.clients:
                raise NotFoundError("业务方不存在")
            kid = self._next("keys")
            self.keys[kid] = {
                "id": kid,
                "client_id": client_id,
                "label": label,
                "key_prefix": key_prefix,
                "key_hash": key_hash,
                "status": 1,
                "expires_at": expires_at,
                "last_used_at": None,
                "created_at": self._now(),
                "revoked_at": None,
            }
            return kid

    def _public_key(self, row: dict) -> dict:
        return {k: v for k, v in row.items() if k != "key_hash"}

    def get_key(self, key_id: int) -> dict | None:
        with self._lock:
            row = self.keys.get(int(key_id))
            return dict(row) if row else None

    def list_keys(self, client_id: int) -> list[dict]:
        with self._lock:
            rows = [dict(k) for k in self.keys.values() if k["client_id"] == int(client_id)]
            rows.sort(key=lambda x: -x["id"])
            return rows

    def revoke_key(self, key_id: int, ts: datetime) -> dict:
        with self._lock:
            row = self.keys.get(int(key_id))
            if not row:
                raise NotFoundError("密钥不存在")
            if int(row["status"]) != 0:
                row["status"] = 0
                row["revoked_at"] = ts
            return dict(row)

    def list_cors_origins(self) -> list[dict]:
        with self._lock:
            rows = [dict(r) for r in self.cors.values()]
            rows.sort(key=lambda x: x["id"])
            return rows

    def get_cors_origin(self, origin_id: int) -> dict | None:
        with self._lock:
            row = self.cors.get(int(origin_id))
            return dict(row) if row else None

    def create_cors_origin(self, pattern: str, note: str) -> int:
        with self._lock:
            if any(r["pattern"] == pattern for r in self.cors.values()):
                raise ConflictError("该放行网址已存在")
            oid = self._next("cors")
            now = self._now()
            self.cors[oid] = {
                "id": oid,
                "pattern": pattern,
                "note": note,
                "status": 1,
                "created_at": now,
                "updated_at": now,
            }
            return oid

    def update_cors_origin(self, origin_id: int, fields: dict) -> None:
        with self._lock:
            row = self.cors.get(int(origin_id))
            if not row:
                raise NotFoundError("放行网址不存在")
            new_pattern = fields.get("pattern", row["pattern"])
            if new_pattern != row["pattern"] and any(
                r["pattern"] == new_pattern and r["id"] != row["id"] for r in self.cors.values()
            ):
                raise ConflictError("该放行网址已存在")
            for key in ("pattern", "note", "status"):
                if key in fields and fields[key] is not None:
                    row[key] = fields[key]
            row["updated_at"] = self._now()

    def delete_cors_origin(self, origin_id: int) -> None:
        with self._lock:
            if int(origin_id) not in self.cors:
                raise NotFoundError("放行网址不存在")
            self.cors.pop(int(origin_id), None)

    def get_settings(self) -> dict:
        with self._lock:
            return dict(self.settings)

    def set_setting(self, key: str, value: str) -> None:
        with self._lock:
            self.settings[key] = value

    def overview_aggregates(
        self,
        start_date: date,
        end_date: date,
        today: date,
        online_since: datetime,
        top_limit: int = 5,
    ) -> dict:
        with self._lock:
            clients = list(self.clients.values())
            clients_total = len(clients)
            clients_active = sum(1 for c in clients if int(c["status"]) == 1)
            online_clients = sum(
                1 for c in clients if c.get("last_seen_at") and c["last_seen_at"] >= online_since
            )
            rows = [
                r for r in self.usage.values() if start_date <= r["stat_date"] <= end_date
            ]
            today_rows = [r for r in rows if r["stat_date"] == today]

            def _tot(rs):
                return {
                    f: sum(int(r[f]) for r in rs)
                    for f in ("requests", "errors", "denied", "text_chars")
                }

            today_active_clients = len(
                {r["client_id"] for r in today_rows if r["client_id"] > 0 and int(r["requests"]) > 0}
            )
            anonymous_today = _tot([r for r in today_rows if r["client_id"] == 0])
            trend_map: dict[date, dict] = {}
            for r in rows:
                bucket = trend_map.setdefault(
                    r["stat_date"],
                    {"stat_date": r["stat_date"], "requests": 0, "errors": 0, "denied": 0, "text_chars": 0},
                )
                for f in ("requests", "errors", "denied", "text_chars"):
                    bucket[f] += int(r[f])
            trend = [trend_map[k] for k in sorted(trend_map)]

            top_map: dict[int, dict] = {}
            for r in rows:
                cid = r["client_id"]
                if cid <= 0:
                    continue
                bucket = top_map.setdefault(
                    cid,
                    {
                        "client_id": cid,
                        "name": self.clients.get(cid, {}).get("name", ""),
                        "requests": 0,
                        "errors": 0,
                        "text_chars": 0,
                    },
                )
                bucket["requests"] += int(r["requests"])
                bucket["errors"] += int(r["errors"])
                bucket["text_chars"] += int(r["text_chars"])
            top_clients = sorted(
                top_map.values(), key=lambda x: (-x["requests"], x["client_id"])
            )[:top_limit]

            def _group(field: str):
                agg: dict[Any, dict] = {}
                for r in rows:
                    key = r[field]
                    bucket = agg.setdefault(
                        key,
                        {field: key, "requests": 0, "errors": 0, "denied": 0, "text_chars": 0},
                    )
                    for f in ("requests", "errors", "denied", "text_chars"):
                        bucket[f] += int(r[f])
                result = list(agg.values())
                result.sort(key=lambda x: (-x["requests"], str(x[field])))
                return result

            return {
                "clients_total": clients_total,
                "clients_active": clients_active,
                "online_clients": online_clients,
                "today_active_clients": today_active_clients,
                "today": _tot(today_rows),
                "anonymous_today": anonymous_today,
                "trend": trend,
                "top_clients": top_clients,
                "by_engine": _group("engine"),
                "by_endpoint": _group("endpoint"),
            }

    def add_audit_log(
        self,
        admin_id: int,
        admin_name: str,
        action: str,
        target_type: str,
        target_id: str,
        detail: Any,
        ip: str,
    ) -> None:
        with self._lock:
            aid = self._next("audit")
            self.audit_logs.append(
                {
                    "id": aid,
                    "admin_id": int(admin_id or 0),
                    "admin_name": admin_name,
                    "action": action,
                    "target_type": target_type,
                    "target_id": str(target_id),
                    "detail": detail,
                    "ip": ip,
                    "created_at": self._now(),
                }
            )

    def list_audit_logs(self, page: int, page_size: int) -> tuple[list[dict], int]:
        with self._lock:
            rows = list(reversed(self.audit_logs))
            total = len(rows)
            start = (page - 1) * page_size
            return [dict(r) for r in rows[start : start + page_size]], total

    def list_request_events(
        self,
        client_id: int | None,
        status_class: str | None,
        from_dt: datetime | None,
        to_dt: datetime | None,
        page: int,
        page_size: int,
    ) -> tuple[list[dict], int]:
        with self._lock:
            rows = list(self.request_events)
            if client_id is not None:
                rows = [r for r in rows if r["client_id"] == int(client_id)]
            if status_class:
                sc = status_class.strip().lower()
                m = re.fullmatch(r"([1-5])xx", sc)
                if m:
                    base = int(m.group(1)) * 100
                    rows = [r for r in rows if base <= r["status_code"] < base + 100]
                elif sc.isdigit():
                    rows = [r for r in rows if r["status_code"] == int(sc)]
                elif sc in ("denied", "401/403"):
                    rows = [r for r in rows if r["status_code"] in (401, 403)]
                elif sc in ("error", "errors"):
                    rows = [r for r in rows if r["status_code"] >= 500]
                else:
                    raise BadRequestError("无效的 status_class")
            if from_dt is not None:
                rows = [r for r in rows if r["created_at"] >= from_dt]
            if to_dt is not None:
                rows = [r for r in rows if r["created_at"] <= to_dt]
            rows.sort(key=lambda r: (r["created_at"], r["id"]), reverse=True)
            total = len(rows)
            start = (page - 1) * page_size
            return [dict(r) for r in rows[start : start + page_size]], total

    def flush_batch(
        self,
        usage_rows: list[tuple],
        events: list[dict],
        activities: list[dict],
        key_updates: list[tuple[datetime, int]],
    ) -> None:
        with self._lock:
            for row in usage_rows:
                stat_date, client_id, endpoint, engine, requests, errors, denied, text_chars = row
                key = (stat_date, client_id, endpoint, engine)
                bucket = self.usage.setdefault(
                    key,
                    {
                        "stat_date": stat_date,
                        "client_id": client_id,
                        "endpoint": endpoint,
                        "engine": engine,
                        "requests": 0,
                        "errors": 0,
                        "denied": 0,
                        "text_chars": 0,
                    },
                )
                bucket["requests"] += int(requests)
                bucket["errors"] += int(errors)
                bucket["denied"] += int(denied)
                bucket["text_chars"] += int(text_chars)
            for ev in events:
                eid = self._next("events")
                row = dict(ev)
                row["id"] = eid
                self.request_events.append(row)
            for act in activities:
                client = self.clients.get(int(act["client_id"]))
                if client:
                    client["last_seen_at"] = act["last_seen_at"]
                    client["last_ip"] = act["last_ip"]
                    client["last_origin"] = act["last_origin"]
                    client["last_user_agent"] = act["last_user_agent"]
                    client["last_endpoint"] = act["last_endpoint"]
            for ts, key_id in key_updates:
                row = self.keys.get(int(key_id))
                if row:
                    if row.get("last_used_at") is None or row["last_used_at"] < ts:
                        row["last_used_at"] = ts

    def cleanup_old_data(self, now: datetime) -> dict:
        usage_cutoff = now.date() - timedelta(days=USAGE_RETENTION_DAYS)
        event_cutoff = now - timedelta(days=EVENT_RETENTION_DAYS)
        audit_cutoff = now - timedelta(days=AUDIT_RETENTION_DAYS)
        with self._lock:
            old_usage = [k for k in self.usage if k[0] < usage_cutoff]
            for k in old_usage:
                self.usage.pop(k, None)
            old_events = [e for e in self.request_events if e["created_at"] < event_cutoff]
            self.request_events = [e for e in self.request_events if e["created_at"] >= event_cutoff]
            old_audits = [a for a in self.audit_logs if a["created_at"] < audit_cutoff]
            self.audit_logs = [a for a in self.audit_logs if a["created_at"] >= audit_cutoff]
            old_sessions = [k for k, v in self.sessions.items() if v["expires_at"] <= now]
            for k in old_sessions:
                self.sessions.pop(k, None)
        return {
            "usage": len(old_usage),
            "events": len(old_events),
            "audits": len(old_audits),
            "sessions": len(old_sessions),
        }


# =========================
# 运行时
# =========================
class AdminRuntime:
    """单进程运行时：保存快照、统计缓冲、后台线程与管理操作入口。"""

    def __init__(
        self,
        config: AdminConfig,
        *,
        logger: logging.Logger | None = None,
        store: Any = None,
    ):
        self.config = config
        self.logger = logger or logging.getLogger("tts-api.admin")
        self.enabled = bool(config.enabled)
        self.store = store
        self.started = False
        self.initialized = False
        self.admin_initialized = False
        self.db_connected = False
        self.last_error = ""
        self.last_snapshot_at: datetime | None = None
        self.builtin_client_id = 0
        self.snapshot: dict = self._empty_snapshot()
        self._lock = threading.RLock()
        self._init_lock = threading.Lock()
        self._last_init_attempt = 0.0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_buffer_warning = 0.0
        self._login_attempts: dict[tuple[str, str], dict] = {}

        # 统计缓冲
        self._buffer_lock = threading.RLock()
        self._usage_buffer: dict[tuple, list[int]] = {}
        self._event_buffer: list[dict] = []
        self._activity_buffer: dict[int, dict] = {}
        self._activity_cooldown: dict[int, float] = {}
        self._key_used_buffer: dict[int, datetime] = {}
        self._last_cleanup_date: date | None = None

    @classmethod
    def from_env(
        cls, *, logger: logging.Logger | None = None, store: Any = None
    ) -> "AdminRuntime":
        return cls(AdminConfig.from_env(), logger=logger, store=store)

    @staticmethod
    def _empty_snapshot() -> dict:
        return {
            "clients": {},
            "keys_by_hash": {},
            "cors_rows": [],
            "cors_patterns": [],
            "cors_managed": False,
            "cors_source": "env",
            "settings": {},
            "admin_count": 0,
        }

    # ---- 生命周期 ----
    def start(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            if self.started:
                return
            self.started = True
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._worker, name="tts-admin-worker", daemon=True
            )
            self._thread.start()
        # 首次同步初始化（短超时），让快照尽快可用；失败交给后台重试。
        try:
            self._try_initialize()
        except Exception as exc:
            self._mark_db_failure("初始化失败", exc)

    def stop(self) -> None:
        if not self.enabled:
            return
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        if self.initialized:
            try:
                self.flush_buffers()
            except Exception as exc:
                self.logger.warning("Admin final flush failed: %s", exc)

    def ensure_ready(self) -> bool:
        """确保运行时已初始化；管理接口在无 lifespan 的测试环境也可懒加载。"""
        if not self.enabled:
            return False
        if self.initialized:
            return True
        now = time.monotonic()
        if now - self._last_init_attempt < 1.0:
            return self.initialized
        self._last_init_attempt = now
        try:
            self._try_initialize()
        except Exception as exc:
            self._mark_db_failure("初始化失败", exc)
        return self.initialized

    def _worker(self) -> None:
        next_snapshot = 0.0
        next_flush = time.monotonic() + self.config.flush_interval_seconds
        next_cleanup = 0.0
        while not self._stop_event.is_set():
            now = time.monotonic()
            if not self.initialized:
                if now >= next_snapshot:
                    try:
                        self._try_initialize()
                        next_snapshot = now + self.config.snapshot_ttl_seconds
                        next_flush = now + self.config.flush_interval_seconds
                    except Exception as exc:
                        self._mark_db_failure("后台重连失败", exc)
                        next_snapshot = now + self.config.retry_interval_seconds
            else:
                if now >= next_snapshot:
                    try:
                        self._load_snapshot()
                        next_snapshot = now + self.config.snapshot_ttl_seconds
                    except Exception as exc:
                        self._mark_db_failure("快照刷新失败", exc)
                        next_snapshot = now + self.config.retry_interval_seconds
                if now >= next_flush:
                    try:
                        self.flush_buffers()
                    except Exception as exc:
                        self._mark_db_failure("统计落库失败", exc)
                    next_flush = now + (
                        self.config.flush_interval_seconds
                        if self.db_connected
                        else self.config.retry_interval_seconds
                    )
                if now >= next_cleanup:
                    self._run_cleanup_safe()
                    next_cleanup = now + 86400.0
            self._stop_event.wait(0.25)

    def _mark_db_failure(self, stage: str, exc: Exception) -> None:
        self.db_connected = False
        self.last_error = f"{stage}: {exc}"
        self.logger.warning("Admin MySQL %s: %s", stage, exc)

    def _mark_db_ok(self) -> None:
        self.db_connected = True
        self.last_error = ""

    def _try_initialize(self) -> None:
        if not self.enabled:
            return
        with self._init_lock:
            if self.initialized:
                return
            if self.store is None:
                self.store = MysqlStore(self.config)
            self.store.ensure_schema()
            builtin = self.store.get_builtin_client()
            if not builtin:
                try:
                    self.store.create_client(BUILTIN_CLIENT_NAME, BUILTIN_CLIENT_NOTE, 1)
                except ConflictError:
                    pass
            admin_count = self.store.count_admin_users()
            if admin_count == 0 and self.config.admin_user and self.config.admin_password:
                if len(self.config.admin_password) < 12:
                    self.logger.warning(
                        "TTS_ADMIN_PASSWORD 少于 12 位，未创建初始管理员"
                    )
                else:
                    uid = self.store.create_admin_user(
                        self.config.admin_user,
                        hash_password(self.config.admin_password),
                    )
                    try:
                        self.store.add_audit_log(
                            uid,
                            self.config.admin_user,
                            "admin.bootstrap",
                            "admin_user",
                            str(uid),
                            {"username": self.config.admin_user},
                            "",
                        )
                    except Exception as exc:
                        self.logger.warning("写入管理员初始化审计失败: %s", exc)
                    self.logger.info("已初始化初始管理员：%s", self.config.admin_user)
                    admin_count = 1
            self.admin_initialized = admin_count > 0
            self._load_snapshot()
            self.initialized = True
            self._mark_db_ok()
            self.logger.info("管理后台数据层就绪")

    def _load_snapshot(self) -> None:
        raw = self.store.load_snapshot_data()
        now = utcnow()
        clients = {int(c["id"]): c for c in raw["clients"]}
        keys_by_hash = {}
        builtin_id = 0
        for client in raw["clients"]:
            if int(client.get("is_builtin") or 0) == 1 and not builtin_id:
                builtin_id = int(client["id"])
        for key in raw["keys"]:
            keys_by_hash[key["key_hash"]] = key
        settings = raw.get("settings") or {}
        managed = str(settings.get("cors_managed", "0")) == "1"
        cors_rows = list(raw.get("cors_origins") or [])
        patterns = [row["pattern"] for row in cors_rows if int(row["status"]) == 1]
        snapshot = {
            "clients": clients,
            "keys_by_hash": keys_by_hash,
            "cors_rows": cors_rows,
            "cors_patterns": patterns if managed else [],
            "cors_managed": managed,
            "cors_source": "db" if managed else "env",
            "settings": settings,
            "admin_count": int(raw.get("admin_count") or 0),
        }
        with self._lock:
            self.snapshot = snapshot
            self.builtin_client_id = builtin_id
            self.admin_initialized = snapshot["admin_count"] > 0
            self.last_snapshot_at = utcnow()
            self.db_connected = True
            self.last_error = ""

    def refresh_snapshot_safe(self) -> bool:
        """写操作后同步刷新；失败保留旧快照并记日志，由定时刷新兜底。"""
        if not self.enabled or not self.initialized:
            return False
        try:
            self._load_snapshot()
            return True
        except Exception as exc:
            self._mark_db_failure("写后刷新失败", exc)
            return False

    # ---- 快照读取（鉴权 / CORS） ----
    def db_auth_enabled(self) -> bool:
        if not self.enabled:
            return False
        with self._lock:
            return bool(self.snapshot["keys_by_hash"])

    def resolve_db_key(self, provided: str) -> dict | None:
        if not provided or not self.enabled:
            return None
        digest = hash_api_key(provided)
        with self._lock:
            snap = self.snapshot
            key = snap["keys_by_hash"].get(digest)
            if not key:
                return None
            if int(key["status"]) != 1:
                return {
                    "ok": False,
                    "status": 403,
                    "detail": "API Key 已吊销",
                    "code": "api_key_revoked",
                    "reason": "key_revoked",
                }
            expires_at = key.get("expires_at")
            if expires_at is not None and expires_at <= utcnow():
                return {
                    "ok": False,
                    "status": 403,
                    "detail": "API Key 已过期",
                    "code": "api_key_expired",
                    "reason": "key_expired",
                }
            client = snap["clients"].get(int(key["client_id"]))
            if not client or int(client["status"]) != 1:
                return {
                    "ok": False,
                    "status": 403,
                    "detail": "业务方已被禁用",
                    "code": "client_disabled",
                    "reason": "client_disabled",
                }
            return {
                "ok": True,
                "client_id": int(key["client_id"]),
                "key_id": int(key["id"]),
                "key_prefix": key["key_prefix"],
                "label": key.get("label", ""),
                "source": "db",
            }

    def cors_snapshot(self) -> dict:
        with self._lock:
            snap = self.snapshot
            return {
                "source": "db" if snap["cors_managed"] else "env",
                "managed": bool(snap["cors_managed"]),
                "patterns": list(snap["cors_patterns"]) if snap["cors_managed"] else [],
            }

    # ---- 统计采集 ----
    def record_usage(
        self,
        *,
        client_id: int = 0,
        endpoint: str = "other",
        engine: str = "",
        requests: int = 1,
        errors: int = 0,
        denied: int = 0,
        text_chars: int = 0,
        key_id: int = 0,
        key_prefix: str = "",
        status_code: int = 0,
        duration_ms: int = 0,
        request_id: str = "",
        ip: str = "",
        origin: str = "",
        user_agent: str = "",
        auth_ok: bool = True,
        record_event: bool = True,
        update_activity: bool = True,
        now: datetime | None = None,
    ) -> None:
        if not self.enabled:
            return
        ts = now or utcnow()
        stat_date = ts.date()
        endpoint = truncate(endpoint or "other", 32)
        engine = truncate(engine or "", 16)
        client_id = int(client_id or 0)
        with self._buffer_lock:
            buf_key = (stat_date, client_id, endpoint, engine)
            if buf_key not in self._usage_buffer:
                if len(self._usage_buffer) >= self.config.usage_buffer_limit:
                    self._usage_buffer.pop(next(iter(self._usage_buffer)))
                    nowm = time.monotonic()
                    if nowm - self._last_buffer_warning > 60:
                        self._last_buffer_warning = nowm
                        self.logger.warning(
                            "管理端统计缓冲已达上限 %s，丢弃最旧条目",
                            self.config.usage_buffer_limit,
                        )
                self._usage_buffer[buf_key] = [0, 0, 0, 0]
            bucket = self._usage_buffer[buf_key]
            bucket[0] += int(requests)
            bucket[1] += int(errors)
            bucket[2] += int(denied)
            bucket[3] += int(text_chars)

            if self.config.events_enabled and record_event and endpoint in ("rest", "ws", "v1", "voices", "auth"):
                self._event_buffer.append(
                    {
                        "created_at": ts,
                        "request_id": truncate(request_id, 64),
                        "client_id": client_id,
                        "key_prefix": truncate(key_prefix, 16),
                        "endpoint": endpoint,
                        "engine": engine,
                        "status_code": int(status_code or 0),
                        "duration_ms": max(0, int(duration_ms or 0)),
                        "text_chars": max(0, int(text_chars or 0)),
                        "ip": truncate(ip, 64),
                        "origin": truncate(origin, 255),
                        "user_agent": truncate(user_agent, 255),
                        "auth_ok": 1 if auth_ok else 0,
                    }
                )
                if len(self._event_buffer) > self.config.event_buffer_limit:
                    del self._event_buffer[
                        : len(self._event_buffer) - self.config.event_buffer_limit
                    ]

            if key_id:
                prev = self._key_used_buffer.get(int(key_id))
                if prev is None or prev < ts:
                    self._key_used_buffer[int(key_id)] = ts

            if update_activity and client_id > 0 and auth_ok:
                nowm = time.monotonic()
                cooldown = self._activity_cooldown.get(client_id, 0.0)
                if client_id not in self._activity_buffer and nowm >= cooldown:
                    self._activity_buffer[client_id] = {
                        "client_id": client_id,
                        "last_seen_at": ts,
                        "last_ip": truncate(ip, 64),
                        "last_origin": truncate(origin, 255),
                        "last_user_agent": truncate(user_agent, 255),
                        "last_endpoint": truncate(endpoint, 64),
                    }
                    self._activity_cooldown[client_id] = nowm + 60.0

    def flush_buffers(self) -> bool:
        if not self.enabled or self.store is None:
            return False
        with self._buffer_lock:
            usage_snapshot = dict(self._usage_buffer)
            events_snapshot = list(self._event_buffer)
            activity_snapshot = dict(self._activity_buffer)
            key_used_snapshot = dict(self._key_used_buffer)
            if not (usage_snapshot or events_snapshot or activity_snapshot or key_used_snapshot):
                return True
            # 先摘除，失败时再合并回去，避免重试造成重复计数。
            self._usage_buffer.clear()
            self._event_buffer.clear()
            self._activity_buffer.clear()
            self._key_used_buffer.clear()

        usage_rows = [
            (k[0], k[1], k[2], k[3], v[0], v[1], v[2], v[3])
            for k, v in usage_snapshot.items()
        ]
        activities = list(activity_snapshot.values())
        key_updates = [(ts, key_id) for key_id, ts in key_used_snapshot.items()]
        try:
            self.store.flush_batch(usage_rows, events_snapshot, activities, key_updates)
            self._mark_db_ok()
            return True
        except Exception as exc:
            with self._buffer_lock:
                for k, v in usage_snapshot.items():
                    bucket = self._usage_buffer.get(k)
                    if bucket is None:
                        if len(self._usage_buffer) >= self.config.usage_buffer_limit:
                            self._usage_buffer.pop(next(iter(self._usage_buffer)))
                        self._usage_buffer[k] = list(v)
                    else:
                        for i in range(4):
                            bucket[i] += v[i]
                if events_snapshot:
                    self._event_buffer = (events_snapshot + self._event_buffer)[
                        -self.config.event_buffer_limit :
                    ]
                for cid, act in activity_snapshot.items():
                    existing = self._activity_buffer.get(cid)
                    if existing is None or act["last_seen_at"] > existing["last_seen_at"]:
                        self._activity_buffer[cid] = act
                for kid, ts in key_used_snapshot.items():
                    prev = self._key_used_buffer.get(kid)
                    if prev is None or prev < ts:
                        self._key_used_buffer[kid] = ts
            raise exc

    def _run_cleanup_safe(self) -> None:
        try:
            self.store.cleanup_old_data(utcnow())
            self._last_cleanup_date = utcnow().date()
        except Exception as exc:
            self.logger.warning("管理端历史数据清理失败: %s", exc)

    # ---- 管理操作 ----
    def call(self, method_name: str, *args, **kwargs):
        if self.store is None:
            raise UnavailableError("数据库未初始化")
        try:
            return getattr(self.store, method_name)(*args, **kwargs)
        except AdminError:
            raise
        except Exception as exc:
            self.db_connected = False
            self.last_error = f"数据库调用失败: {exc}"
            self.logger.warning("Admin store call %s failed: %s", method_name, exc)
            raise UnavailableError("数据库暂时不可用，请稍后重试") from exc

    def audit(
        self,
        admin_id: int,
        admin_name: str,
        action: str,
        *,
        target_type: str = "",
        target_id: Any = "",
        detail: Any = None,
        ip: str = "",
    ) -> None:
        try:
            self.call(
                "add_audit_log",
                admin_id,
                admin_name,
                action,
                target_type,
                str(target_id) if target_id is not None else "",
                detail,
                ip,
            )
        except Exception as exc:
            self.logger.warning("写入审计日志失败 (%s): %s", action, exc)

    def login(self, username: str, password: str, ip: str, user_agent: str) -> dict:
        if not self.enabled:
            raise UnavailableError("管理后台未启用（未配置数据库）")
        if not self.ensure_ready():
            raise UnavailableError("管理后台暂不可用：数据库连接失败")
        if not self.admin_initialized:
            raise UnavailableError(
                "未初始化管理员：请设置 TTS_ADMIN_USER 与 TTS_ADMIN_PASSWORD（至少 12 位）后重启服务"
            )
        key = (ip or "", username or "")
        nowm = time.monotonic()
        with self._lock:
            state = self._login_attempts.get(key)
            if state and state.get("locked_until"):
                if state["locked_until"] > nowm:
                    remaining = int(state["locked_until"] - nowm) + 1
                    raise TooManyRequestsError(f"登录失败次数过多，请 {remaining} 秒后再试")
                self._login_attempts.pop(key, None)
            # 清理过期键，避免内存无限增长
            if len(self._login_attempts) > 2048:
                for k in list(self._login_attempts.keys()):
                    st = self._login_attempts.get(k)
                    if not st or (
                        st.get("locked_until")
                        and st["locked_until"] <= nowm
                        and (not st.get("times") or nowm - st["times"][-1] > LOGIN_WINDOW_SECONDS)
                    ):
                        self._login_attempts.pop(k, None)

        user = self.call("get_admin_by_username", username)
        ok = bool(
            user
            and int(user.get("status", 0)) == 1
            and verify_password(password, user.get("password_hash", ""))
        )
        if not ok:
            with self._lock:
                state = self._login_attempts.setdefault(key, {"times": [], "locked_until": 0.0})
                times = [t for t in state["times"] if nowm - t < LOGIN_WINDOW_SECONDS]
                times.append(nowm)
                state["times"] = times
                locked = len(times) >= LOGIN_MAX_FAILURES
                if locked:
                    state["locked_until"] = nowm + LOGIN_LOCK_SECONDS
                else:
                    state["locked_until"] = 0.0
            self.logger.warning("管理后台登录失败 username=%s ip=%s", username, ip)
            self.audit(
                0,
                username,
                "admin.login_failed",
                target_type="admin_user",
                target_id="",
                detail={"username": username},
                ip=ip,
            )
            if locked:
                raise TooManyRequestsError(
                    f"登录失败次数过多，已锁定 {LOGIN_LOCK_SECONDS // 60} 分钟"
                )
            raise AuthenticationError("用户名或密码错误")
        with self._lock:
            self._login_attempts.pop(key, None)

        ts = utcnow()
        token = secrets.token_urlsafe(32)
        expires_at = ts + timedelta(seconds=ADMIN_SESSION_SECONDS)
        self.call(
            "create_session",
            int(user["id"]),
            hash_token(token),
            expires_at,
            ip,
            user_agent,
        )
        try:
            self.call("update_admin_login", int(user["id"]), ts, ip)
        except Exception:
            pass
        self.audit(
            int(user["id"]),
            user["username"],
            "admin.login",
            target_type="admin_user",
            target_id=str(user["id"]),
            ip=ip,
        )
        return {
            "token": token,
            "expires_at": expires_at,
            "user": {"id": int(user["id"]), "username": user["username"]},
        }

    def validate_session(self, token: str) -> dict | None:
        if not self.enabled or not token:
            return None
        try:
            row = self.call("get_session", hash_token(token), utcnow())
        except AdminError:
            raise
        except Exception:
            return None
        if not row:
            return None
        return {"id": int(row["user_id"]), "username": row["username"]}

    def logout(self, token: str) -> None:
        if not self.enabled or not token:
            return
        try:
            self.call("delete_session", hash_token(token))
        except Exception as exc:
            self.logger.warning("注销会话失败: %s", exc)

    # ---- 状态 ----
    def status_info(self, env_cors_origins: list[str]) -> dict:
        with self._lock:
            snap = self.snapshot
            last_snapshot_at = self.last_snapshot_at
            admin_initialized = self.admin_initialized
        with self._buffer_lock:
            usage_buffered = len(self._usage_buffer)
            events_buffered = len(self._event_buffer)
        source = "db" if snap["cors_managed"] else "env"
        patterns = list(snap["cors_patterns"]) if snap["cors_managed"] else list(env_cors_origins)
        return {
            "db_configured": bool(self.enabled),
            "db_connected": bool(self.db_connected),
            "db_error": self.last_error or None,
            "db_host": self.config.db_host if self.enabled else "",
            "db_name": self.config.db_name if self.enabled else "",
            "initialized": bool(self.initialized),
            "admin_initialized": bool(admin_initialized),
            "degraded": bool(self.enabled and self.initialized and not self.db_connected),
            "degraded_reason": self.last_error or None,
            "last_snapshot_at": iso_utc(last_snapshot_at) if last_snapshot_at else None,
            "snapshot_ttl_seconds": self.config.snapshot_ttl_seconds,
            "clients_count": len(snap["clients"]),
            "keys_count": len(snap["keys_by_hash"]),
            "cors_source": source,
            "cors_managed": bool(snap["cors_managed"]),
            "cors_patterns_count": len(patterns),
            "usage_buffer_size": usage_buffered,
            "usage_buffer_limit": self.config.usage_buffer_limit,
            "event_buffer_size": events_buffered,
            "event_buffer_limit": self.config.event_buffer_limit,
            "events_enabled": self.config.events_enabled,
            "retention": {
                "usage_days": USAGE_RETENTION_DAYS,
                "events_days": EVENT_RETENTION_DAYS,
                "audit_days": AUDIT_RETENTION_DAYS,
            },
            "flush_interval_seconds": self.config.flush_interval_seconds,
        }


__all__ = [
    "AdminConfig",
    "AdminRuntime",
    "AdminError",
    "BadRequestError",
    "AuthenticationError",
    "NotFoundError",
    "ConflictError",
    "TooManyRequestsError",
    "UnavailableError",
    "MysqlStore",
    "MemoryStore",
    "BUILTIN_CLIENT_NAME",
    "ADMIN_COOKIE_NAME",
    "ADMIN_SESSION_SECONDS",
    "generate_api_key",
    "hash_api_key",
    "hash_password",
    "verify_password",
    "hash_token",
    "utcnow",
    "iso_utc",
    "parse_iso_datetime",
    "canonical_origin",
    "normalize_cors_pattern",
    "match_cors_origin",
    "endpoint_group",
]
