# -*- coding: utf-8 -*-
"""管理后台 HTTP 接口（/api/admin/*）。"""
from __future__ import annotations

import asyncio
import logging
from datetime import date, datetime, timedelta
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from admin_store import (
    ADMIN_COOKIE_NAME,
    ADMIN_SESSION_SECONDS,
    AdminError,
    AdminRuntime,
    BadRequestError,
    NotFoundError,
    generate_api_key,
    iso_utc,
    match_cors_origin,
    normalize_cors_pattern,
    parse_iso_datetime,
    utcnow,
    canonical_origin,
)

logger = logging.getLogger("tts-api.admin.routes")


# =========================
# 请求模型
# =========================
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=255)


class ClientCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    note: str = Field(default="", max_length=255)
    create_key: bool = False
    key_label: str = Field(default="", max_length=64)
    expires_at: str | None = None


class ClientUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=100)
    note: str | None = Field(default=None, max_length=255)
    status: int | None = None


class KeyCreate(BaseModel):
    label: str = Field(default="", max_length=64)
    expires_at: str | None = None


class CorsCreate(BaseModel):
    pattern: str = Field(min_length=1, max_length=255)
    note: str = Field(default="", max_length=255)


class CorsUpdate(BaseModel):
    pattern: str | None = Field(default=None, max_length=255)
    note: str | None = Field(default=None, max_length=255)
    status: int | None = None


class CorsTestRequest(BaseModel):
    origin: str = Field(min_length=1, max_length=512)


# =========================
# 小工具
# =========================
def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _host_of(value: str) -> str:
    try:
        return (value or "").split("://", 1)[-1].split("/", 1)[0].lower()
    except Exception:
        return ""


def _check_csrf(request: Request) -> None:
    """SameSite=Strict + 写操作 JSON 内容类型与 Origin 同源校验。"""
    method = request.method.upper()
    if method not in ("POST", "PATCH", "PUT", "DELETE"):
        return
    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(
            status_code=403,
            detail="跨站请求被拒绝：写操作必须使用 application/json",
        )
    origin = request.headers.get("origin")
    if origin:
        host = (request.headers.get("host") or "").strip().lower()
        if not host or _host_of(origin) != host:
            raise HTTPException(status_code=403, detail="跨站请求被拒绝：来源不同源")


def _text(value: Any, field: str, *, max_len: int, required: bool = False) -> str:
    text = "" if value is None else str(value).strip()
    if required and not text:
        raise BadRequestError(f"{field} 不能为空")
    if len(text) > max_len:
        raise BadRequestError(f"{field} 长度不能超过 {max_len}")
    return text


def _parse_expires_at(value: str | None) -> datetime | None:
    try:
        dt = parse_iso_datetime(value)
    except (ValueError, TypeError):
        raise BadRequestError("expires_at 格式无效，应为 ISO8601 时间") from None
    if dt is not None and dt <= utcnow():
        raise BadRequestError("expires_at 必须晚于当前时间")
    return dt


def _public_key(row: dict) -> dict:
    out = dict(row)
    out.pop("key_hash", None)
    out.pop("password_hash", None)
    return out


def _fill_daily(rows: list[dict], start: date, end: date) -> list[dict]:
    by_date: dict[str, dict] = {}
    for row in rows:
        raw_date = row.get("stat_date")
        if isinstance(raw_date, (datetime, date)):
            key = raw_date.strftime("%Y-%m-%d")
        else:
            key = str(raw_date)[:10]
        by_date[key] = {
            "date": key,
            "requests": int(row.get("requests") or 0),
            "errors": int(row.get("errors") or 0),
            "denied": int(row.get("denied") or 0),
            "text_chars": int(row.get("text_chars") or 0),
        }
    out = []
    current = start
    while current <= end:
        key = current.isoformat()
        out.append(
            by_date.get(
                key,
                {"date": key, "requests": 0, "errors": 0, "denied": 0, "text_chars": 0},
            )
        )
        current += timedelta(days=1)
    return out


def _sum_totals(rows: list[dict]) -> dict:
    totals = {"requests": 0, "errors": 0, "denied": 0, "text_chars": 0}
    for row in rows:
        for field in totals:
            totals[field] += int(row.get(field) or 0)
    return totals


# =========================
# 路由构建
# =========================
class _RuntimeProxy:
    """按请求动态解析 app.ADMIN_RUNTIME，便于测试替换内存实现。"""

    def __init__(self, provider):
        self._provider = provider

    def __getattr__(self, name: str):
        target = self._provider() if callable(self._provider) else self._provider
        return getattr(target, name)


def build_admin_router(
    runtime: AdminRuntime | Callable[[], AdminRuntime],
    *,
    env_cors_provider: Callable[[], list[str]],
    log_lines_provider: Callable[[], list[str]],
) -> APIRouter:
    runtime = _RuntimeProxy(runtime)
    router = APIRouter(prefix="/api/admin", tags=["admin"])

    async def ensure_ready() -> None:
        if not runtime.enabled:
            raise HTTPException(status_code=503, detail="管理后台未启用（未配置数据库）")
        ready = await asyncio.to_thread(runtime.ensure_ready)
        if not ready:
            raise HTTPException(status_code=503, detail="管理后台暂不可用：数据库连接失败")
        if not runtime.admin_initialized:
            raise HTTPException(
                status_code=503,
                detail="未初始化管理员：请设置 TTS_ADMIN_USER 与 TTS_ADMIN_PASSWORD（至少 12 位）后重启服务",
            )

    async def require_admin(request: Request) -> dict:
        await ensure_ready()
        token = request.cookies.get(ADMIN_COOKIE_NAME, "")
        if not token:
            raise HTTPException(status_code=401, detail="未登录或会话已过期")
        try:
            user = await asyncio.to_thread(runtime.validate_session, token)
        except AdminError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        if not user:
            raise HTTPException(status_code=401, detail="未登录或会话已过期")
        _check_csrf(request)
        request.state.admin_user = user
        return user

    async def call(method_name: str, *args, **kwargs):
        return await asyncio.to_thread(runtime.call, method_name, *args, **kwargs)

    async def refresh_snapshot() -> None:
        await asyncio.to_thread(runtime.refresh_snapshot_safe)

    def audit(user: dict, request: Request, action: str, *, target_type: str = "", target_id: Any = "", detail: Any = None):
        runtime.audit(
            int(user.get("id") or 0),
            user.get("username", ""),
            action,
            target_type=target_type,
            target_id="" if target_id is None else str(target_id),
            detail=detail,
            ip=_client_ip(request),
        )

    async def db_call_or_503(func, *args, **kwargs):
        try:
            return await func(*args, **kwargs)
        except AdminError:
            raise
        except HTTPException:
            raise

    # ---------------- 认证 ----------------
    @router.post("/login")
    async def admin_login(payload: LoginRequest, request: Request):
        _check_csrf(request)
        if not runtime.enabled:
            raise HTTPException(status_code=503, detail="管理后台未启用（未配置数据库）")
        ip = _client_ip(request)
        user_agent = (request.headers.get("user-agent") or "")[:255]
        result = await asyncio.to_thread(
            runtime.login, payload.username.strip(), payload.password, ip, user_agent
        )
        response = JSONResponse(
            {
                "user": result["user"],
                "expires_at": iso_utc(result["expires_at"]),
            }
        )
        response.set_cookie(
            key=ADMIN_COOKIE_NAME,
            value=result["token"],
            max_age=ADMIN_SESSION_SECONDS,
            path="/",
            httponly=True,
            secure=bool(runtime.config.cookie_secure),
            samesite="strict",
        )
        return response

    @router.post("/logout")
    async def admin_logout(request: Request, user: dict = Depends(require_admin)):
        token = request.cookies.get(ADMIN_COOKIE_NAME, "")
        await asyncio.to_thread(runtime.logout, token)
        audit(user, request, "admin.logout", target_type="admin_user", target_id=user.get("id"))
        response = JSONResponse({"ok": True})
        response.delete_cookie(key=ADMIN_COOKIE_NAME, path="/", samesite="strict")
        return response

    @router.get("/me")
    async def admin_me(user: dict = Depends(require_admin)):
        return {"id": int(user["id"]), "username": user["username"]}

    # ---------------- 概览 ----------------
    @router.get("/overview")
    async def admin_overview(
        days: int = Query(default=7, ge=1, le=90),
        user: dict = Depends(require_admin),
    ):
        today = utcnow().date()
        start = today - timedelta(days=days - 1)
        online_since = utcnow() - timedelta(minutes=5)
        agg = await call(
            "overview_aggregates", start, today, today, online_since, 5
        )
        agg = dict(agg)
        agg["trend"] = _fill_daily(agg.get("trend") or [], start, today)
        agg["days"] = days
        agg["start_date"] = start.isoformat()
        agg["end_date"] = today.isoformat()
        agg["generated_at"] = iso_utc(utcnow())
        return iso_utc(agg)

    # ---------------- 业务方 ----------------
    @router.get("/clients")
    async def admin_clients(
        query: str = Query(default="", max_length=100),
        status: int | None = Query(default=None, ge=0, le=1),
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=20, ge=1, le=100),
        user: dict = Depends(require_admin),
    ):
        today = utcnow().date()
        week_start = today - timedelta(days=6)
        items, total = await call(
            "list_clients", query.strip(), status, page, page_size, today, week_start
        )
        return iso_utc(
            {
                "items": items,
                "total": total,
                "page": page,
                "page_size": page_size,
                "pages": (total + page_size - 1) // page_size if total else 0,
            }
        )

    @router.post("/clients", status_code=201)
    async def admin_create_client(
        payload: ClientCreate,
        request: Request,
        user: dict = Depends(require_admin),
    ):
        name = _text(payload.name, "name", max_len=100, required=True)
        note = _text(payload.note, "note", max_len=255)
        # 先校验随首把密钥提交的字段，避免校验失败却已留下孤儿业务方。
        label = ""
        expires_at = None
        if payload.create_key:
            label = _text(payload.key_label, "key_label", max_len=64)
            expires_at = _parse_expires_at(payload.expires_at)
        client_id = await call("create_client", name, note, 0)
        client = await call("get_client", client_id)
        result = dict(client)
        if payload.create_key:
            created_key = await _issue_key(client_id, label, expires_at)
            result["created_key"] = created_key
            audit(
                user,
                request,
                "key.create",
                target_type="api_key",
                target_id=created_key["id"],
                detail={
                    "client_id": client_id,
                    "key_prefix": created_key["key_prefix"],
                    "label": label,
                },
            )
        audit(
            user,
            request,
            "client.create",
            target_type="api_client",
            target_id=client_id,
            detail={"name": name},
        )
        await refresh_snapshot()
        return iso_utc(result)

    async def _issue_key(client_id: int, label: str, expires_at: datetime | None) -> dict:
        plaintext, prefix, key_hash = generate_api_key()
        key_id = await call(
            "create_key", int(client_id), label, prefix, key_hash, expires_at
        )
        row = await call("get_key", key_id)
        result = _public_key(row)
        result["client_id"] = int(client_id)
        result["key"] = plaintext
        return result

    @router.patch("/clients/{client_id}")
    async def admin_update_client(
        client_id: int,
        payload: ClientUpdate,
        request: Request,
        user: dict = Depends(require_admin),
    ):
        existing = await call("get_client", client_id)
        if not existing:
            raise NotFoundError("业务方不存在")
        is_builtin = int(existing.get("is_builtin") or 0) == 1
        fields: dict[str, Any] = {}
        if payload.name is not None:
            if is_builtin:
                raise BadRequestError("内置业务方仅可修改备注")
            name = _text(payload.name, "name", max_len=100, required=True)
            if name != existing["name"]:
                fields["name"] = name
        if payload.note is not None:
            fields["note"] = _text(payload.note, "note", max_len=255)
        if payload.status is not None:
            if is_builtin:
                raise BadRequestError("内置业务方仅可修改备注")
            if payload.status not in (0, 1):
                raise BadRequestError("status 只能为 0 或 1")
            fields["status"] = int(payload.status)
        if fields:
            await call("update_client", client_id, fields)
        updated = await call("get_client", client_id)
        changed = {k: v for k, v in fields.items() if k == "status" or existing.get(k) != v}
        if changed:
            audit(
                user,
                request,
                "client.update",
                target_type="api_client",
                target_id=client_id,
                detail=changed,
            )
        await refresh_snapshot()
        return iso_utc(updated)

    @router.get("/clients/{client_id}/usage")
    async def admin_client_usage(
        client_id: int,
        days: int = Query(default=7, ge=1, le=180),
        user: dict = Depends(require_admin),
    ):
        client = await call("get_client", client_id)
        if not client:
            raise NotFoundError("业务方不存在")
        today = utcnow().date()
        start = today - timedelta(days=days - 1)
        usage = await call("client_usage", client_id, start, today)
        daily = _fill_daily(usage.get("daily") or [], start, today)

        def _conv(rows):
            out = []
            for row in rows or []:
                item = dict(row)
                for f in ("requests", "errors", "denied", "text_chars"):
                    item[f] = int(item.get(f) or 0)
                out.append(item)
            return out

        by_endpoint = _conv(usage.get("by_endpoint"))
        by_engine = _conv(usage.get("by_engine"))
        totals = _sum_totals(daily)
        return iso_utc(
            {
                "client_id": int(client_id),
                "client": {
                    "id": int(client["id"]),
                    "name": client["name"],
                    "note": client.get("note", ""),
                    "status": int(client["status"]),
                    "is_builtin": int(client.get("is_builtin") or 0),
                },
                "days": days,
                "start_date": start.isoformat(),
                "end_date": today.isoformat(),
                "totals": totals,
                "daily": daily,
                "by_endpoint": by_endpoint,
                "by_engine": by_engine,
            }
        )

    @router.get("/clients/{client_id}/keys")
    async def admin_client_keys(
        client_id: int,
        user: dict = Depends(require_admin),
    ):
        client = await call("get_client", client_id)
        if not client:
            raise NotFoundError("业务方不存在")
        rows = await call("list_keys", client_id)
        return iso_utc({"items": [_public_key(r) for r in rows], "total": len(rows)})

    @router.post("/clients/{client_id}/keys", status_code=201)
    async def admin_create_key(
        client_id: int,
        payload: KeyCreate,
        request: Request,
        user: dict = Depends(require_admin),
    ):
        client = await call("get_client", client_id)
        if not client:
            raise NotFoundError("业务方不存在")
        if int(client.get("is_builtin") or 0) == 1:
            raise BadRequestError("内置业务方使用环境变量 TTS_API_KEY，不支持发放数据库密钥")
        label = _text(payload.label, "label", max_len=64)
        expires_at = _parse_expires_at(payload.expires_at)
        result = await _issue_key(client_id, label, expires_at)
        audit(
            user,
            request,
            "key.create",
            target_type="api_key",
            target_id=result["id"],
            detail={
                "client_id": int(client_id),
                "key_prefix": result["key_prefix"],
                "label": label,
            },
        )
        await refresh_snapshot()
        return iso_utc(result)

    @router.post("/keys/{key_id}/revoke")
    async def admin_revoke_key(
        key_id: int,
        request: Request,
        user: dict = Depends(require_admin),
    ):
        existing = await call("get_key", key_id)
        if not existing:
            raise NotFoundError("密钥不存在")
        already_revoked = int(existing.get("status") or 0) == 0
        row = existing
        if not already_revoked:
            row = await call("revoke_key", key_id, utcnow())
            audit(
                user,
                request,
                "key.revoke",
                target_type="api_key",
                target_id=key_id,
                detail={
                    "client_id": int(row.get("client_id") or 0),
                    "key_prefix": row.get("key_prefix", ""),
                },
            )
            await refresh_snapshot()
        result = _public_key(row)
        result["already_revoked"] = already_revoked
        return iso_utc(result)

    # ---------------- 放行网址 ----------------
    @router.get("/cors-origins")
    async def admin_cors_list(user: dict = Depends(require_admin)):
        items = await call("list_cors_origins")
        snap = runtime.cors_snapshot()
        env_origins = list(env_cors_provider())
        effective = list(snap["patterns"]) if snap["source"] == "db" else env_origins
        return iso_utc(
            {
                "items": items,
                "managed": snap["managed"],
                "source": snap["source"],
                "effective": effective,
                "env_origins": env_origins,
                "boundary_note": "CORS 白名单只决定浏览器是否允许跨域读取响应，不是访问控制；删除网址不会阻止 curl/脚本直接调用，真正门禁是 API Key 与反向代理。",
            }
        )

    @router.post("/cors-origins", status_code=201)
    async def admin_cors_create(
        payload: CorsCreate,
        request: Request,
        user: dict = Depends(require_admin),
    ):
        pattern = normalize_cors_pattern(payload.pattern)
        note = _text(payload.note, "note", max_len=255)
        origin_id = await call("create_cors_origin", pattern, note)
        await call("set_setting", "cors_managed", "1")
        await refresh_snapshot()
        row = await call("get_cors_origin", origin_id)
        audit(
            user,
            request,
            "cors.create",
            target_type="cors_origin",
            target_id=origin_id,
            detail={"pattern": pattern},
        )
        return iso_utc(row)

    @router.patch("/cors-origins/{origin_id}")
    async def admin_cors_update(
        origin_id: int,
        payload: CorsUpdate,
        request: Request,
        user: dict = Depends(require_admin),
    ):
        existing = await call("get_cors_origin", origin_id)
        if not existing:
            raise NotFoundError("放行网址不存在")
        fields: dict[str, Any] = {}
        if payload.pattern is not None:
            fields["pattern"] = normalize_cors_pattern(payload.pattern)
        if payload.note is not None:
            fields["note"] = _text(payload.note, "note", max_len=255)
        if payload.status is not None:
            if payload.status not in (0, 1):
                raise BadRequestError("status 只能为 0 或 1")
            fields["status"] = int(payload.status)
        if fields:
            await call("update_cors_origin", origin_id, fields)
            await call("set_setting", "cors_managed", "1")
            await refresh_snapshot()
            audit(
                user,
                request,
                "cors.update",
                target_type="cors_origin",
                target_id=origin_id,
                detail=fields,
            )
        row = await call("get_cors_origin", origin_id)
        return iso_utc(row)

    @router.delete("/cors-origins/{origin_id}")
    async def admin_cors_delete(
        origin_id: int,
        request: Request,
        user: dict = Depends(require_admin),
    ):
        existing = await call("get_cors_origin", origin_id)
        if not existing:
            raise NotFoundError("放行网址不存在")
        await call("delete_cors_origin", origin_id)
        await refresh_snapshot()
        audit(
            user,
            request,
            "cors.delete",
            target_type="cors_origin",
            target_id=origin_id,
            detail={"pattern": existing.get("pattern", "")},
        )
        return {"ok": True, "deleted": origin_id}

    @router.post("/cors-origins/test")
    async def admin_cors_test(
        payload: CorsTestRequest,
        user: dict = Depends(require_admin),
    ):
        snap = runtime.cors_snapshot()
        source = snap["source"]
        patterns = list(snap["patterns"]) if source == "db" else list(env_cors_provider())
        allowed, matched = match_cors_origin(payload.origin, patterns)
        return {
            "origin": payload.origin,
            "valid": canonical_origin(payload.origin) is not None,
            "allowed": bool(allowed),
            "matched_rule": matched,
            "source": source,
            "effective_count": len(patterns),
        }

    # ---------------- 日志 / 请求 / 审计 / 系统 ----------------
    @router.get("/logs")
    async def admin_logs(
        limit: int = Query(default=200, ge=1, le=1000),
        user: dict = Depends(require_admin),
    ):
        lines = log_lines_provider()
        return {
            "limit": limit,
            "total_buffered": len(lines),
            "lines": lines[-limit:],
        }

    @router.get("/requests")
    async def admin_requests(
        client_id: int | None = Query(default=None, ge=0),
        status_class: str | None = Query(default=None, max_length=16),
        from_: str | None = Query(default=None, alias="from"),
        to_: str | None = Query(default=None, alias="to"),
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=200),
        user: dict = Depends(require_admin),
    ):
        try:
            from_dt = parse_iso_datetime(from_)
            to_dt = parse_iso_datetime(to_)
        except (ValueError, TypeError):
            raise HTTPException(status_code=422, detail="from/to 时间格式无效，应为 ISO8601") from None
        items, total = await call(
            "list_request_events",
            client_id,
            status_class,
            from_dt,
            to_dt,
            page,
            page_size,
        )
        return iso_utc(
            {
                "items": items,
                "total": total,
                "page": page,
                "page_size": page_size,
                "pages": (total + page_size - 1) // page_size if total else 0,
            }
        )

    @router.get("/audit-logs")
    async def admin_audit_logs(
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=20, ge=1, le=100),
        user: dict = Depends(require_admin),
    ):
        items, total = await call("list_audit_logs", page, page_size)
        return iso_utc(
            {
                "items": items,
                "total": total,
                "page": page,
                "page_size": page_size,
                "pages": (total + page_size - 1) // page_size if total else 0,
            }
        )

    @router.get("/system/status")
    async def admin_system_status(user: dict = Depends(require_admin)):
        return iso_utc(runtime.status_info(list(env_cors_provider())))

    return router
