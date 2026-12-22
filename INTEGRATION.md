# 业务网站对接 TTS-API 指南

面向需要在自己的业务网站里接入语音合成（TTS）能力的前后端开发同学。读完后你应该能：**选对接口、把密钥放对位置、正确处理流式音频和失败重试**。

- 服务能力：把文本转成语音音频（MP3 / PCM / WAV / Opus / AAC / FLAC）。
- 双引擎：`kokoro`（本机 CPU 推理，免费、可离线、首字延迟略高）与 `edge`（微软云端音色，更自然、需要服务器能访问微软）。
- 浏览器打开 `https://tts.api.nofuzz.cn/api` 可看到带在线测试器的文档页。

### 线上环境（当前）

| 项              | 值                                                                                    |
| -------------- | ------------------------------------------------------------------------------------ |
| 线上地址 / 自带 UI   | `https://tts.api.nofuzz.cn/index.html`                                               |
| API Base URL   | `https://tts.api.nofuzz.cn`                                                          |
| API 文档页（在线测试器） | `https://tts.api.nofuzz.cn/api`                                                      |
| 健康检查           | `GET https://tts.api.nofuzz.cn/`（当前返回 `200`、`ready: true`、`max_text_length: 100000`） |
| 鉴权             | 已开启：不带密钥调用会返回 `401`                                                                  |
| API Key        | **需向服务提供方（接口负责人）申请获取**，没有自助注册入口；拿到后只放服务端，不要写进前端或仓库                                   |
| 跨域             | 当前不限制来源（预检返回 `Access-Control-Allow-Origin: *`），任意站点的浏览器都可跨域请求；但业务接入仍建议走后端代理，见第 1 节   |

---

## 1. 先选接入方式

业务网站通常有三类接入姿势，**优先选第 1 种**：

| 方式                   | 调用链路                 | 适用场景                 | 密钥是否暴露                   |
| -------------------- | -------------------- | -------------------- | ------------------------ |
| **① 业务后端代理（推荐）**     | 浏览器 → 你的后端 → TTS-API | 官网朗读、AI 客服、文章播报、语音提示 | 否，密钥只在服务端                |
| ② 浏览器直连 REST         | 浏览器 → TTS-API（跨域）    | 内部后台、可信内网页面          | **会暴露**，任何访客都能从 JS 里拿到密钥 |
| ③ 服务端直连 / OpenAI SDK | 你的服务 → TTS-API       | 已有后端任务、智能体、批量生成      | 否                        |

> 结论：**给公网业务网站用，一律走 ①（后端代理）**。TTS-API 的 `TTS_API_KEY` 是长期有效的单一密钥，没有按用户签发临时票据的能力，一旦写进前端 JS 就等于公开。
>
> 方式 ② 当前技术上可直接调通（线上跨域不限制来源），但密钥仍会暴露在前端 JS 里，只建议在页面仅内网可见、或你接受“密钥可能泄露、随时可轮换”时使用；若服务方后续收紧跨域白名单，还需提前把你的业务域名报给服务方加入。

---

## 2. 接入前准备

### 2.1 地址与密钥

| 项        | 取值                          | 说明                                                                        |
| -------- | --------------------------- | ------------------------------------------------------------------------- |
| Base URL | `https://tts.api.nofuzz.cn` | 线上 HTTPS 地址；自带 UI 在 `https://tts.api.nofuzz.cn/index.html`                |
| API Key  | 服务端配置的 `TTS_API_KEY`        | **向服务提供方申请获取**（线上为 `401` 鉴权开启状态，没有密钥无法调用）；**放服务端环境变量**，不要提交进代码仓库、不要下发给浏览器 |

鉴权携带方式：

- REST：优先请求头 `X-API-Key: <密钥>`；也支持 `Authorization: Bearer <密钥>`（如果前面还有 Caddy Basic Auth，`X-API-Key` 不会和 `Authorization` 冲突，更省心）。
- WebSocket：`/ws/tts?key=<密钥>`（浏览器 WS 握手不能自定义请求头）。
- `/v1/*`（OpenAI 兼容）：`Authorization: Bearer <密钥>` 或 `X-API-Key`；**不会**因为带了浏览器的 `Origin`/`Referer` 而免密。
- 仅自带页面 `/index.html`、`/api` 和健康检查 `GET /`、静态资源免密；业务站点的页面属于外部客户端，必须带密钥。

### 2.2 跨域（仅方式 ② 需要）

**当前线上不限制来源**：实测 `OPTIONS` 预检返回 `Access-Control-Allow-Origin: *`，允许任意 `Origin` 跨域调用，所以业务前端直接 `fetch('https://tts.api.nofuzz.cn/api/tts', ...)` 在浏览器里可以跑通。

但仍然注意：

- 跨域放开不等于免鉴权：**正式请求仍必须带 API Key**，不带会得到 `401`（`401` 响应本身也带 CORS 头，前端能读到状态码）。
- 跨域预检 `OPTIONS` 不需要密钥。
- 跨域请求不使用 Cookie，鉴权完全靠 `X-API-Key` / `Authorization` 请求头。
- 浏览器直连会把密钥放进前端，属于暴露风险；且服务方以后若把 `TTS_CORS_ALLOW_ORIGINS` 改为具体域名，未加入白名单的站点会被浏览器拦截。若确实要直连，请提前把业务站点来源报给服务方加入白名单。
- 走方式 ①（业务后端代理）时，CORS 由你自己的后端处理，与 TTS-API 的跨域配置无关。

### 2.3 确认服务已就绪

启动/重启期间（模型下载、预热）服务会返回 `503`，调用前先探活：

```http
GET /            # 无需密钥
```

```json
{ "status": "v0.12 engine running", "ready": true, "max_text_length": 100000 }
```

- 只有 HTTP `200` 且 `ready: true` 才可合成；`503` 时正常按退避重试即可，不要把它当业务错误。
- `max_text_length` 就是当前部署允许的单次最大字符数（由服务端 `MAX_TEXT_LENGTH` 决定），前端输入上限和切分阈值请以这个值为准，不要写死。
- 当前线上实测为 `100000`；该值由服务方配置决定、后续可能调整（其他部署环境常见 2000～5000），**每次都以 `GET /` 的返回值为准**。即便上限很大，长文本仍建议在业务侧分段，避免撞网关/穿透超时。

### 2.4 验证密钥是否可用

```http
GET /api/auth
X-API-Key: <密钥>
```

| 状态  | 响应                                                                | 含义                |
| --- | ----------------------------------------------------------------- | ----------------- |
| 200 | `{"auth":"enabled","authorized":true}`                            | 密钥正确              |
| 200 | `{"auth":"disabled","authorized":true}`                           | 服务没开启鉴权（仅内网/本地常见） |
| 401 | `{"auth":"enabled","authorized":false,"detail":"缺少或错误的 API Key"}` | 密钥缺失或错误           |

---

## 3. 先选引擎和音色

| 引擎       | 特点                                      | 适合                  |
| -------- | --------------------------------------- | ------------------- |
| `edge`   | 微软云端音色，自然度高，音色多（普通话、方言、粤语、台湾腔、英式/美式英语等） | 面向终端用户的公网业务（默认推荐）   |
| `kokoro` | 本机 CPU 推理，不依赖外网，音色固定（中文 8 个、英文 19 个）    | 内网/离线、对成本或外部依赖敏感的场景 |

**重要差异：**

1. `POST /api/tts` 和 `/ws/tts` 的默认值是 `engine=kokoro`、`voice=zf_xiaoxiao`。  
   **显式传 `engine: "edge"` 时必须同时传 `voice`（Edge 音色 ID）**；如果省略 `voice`，它会沿用默认的 `zf_xiaoxiao`，Edge 不认识这个音色，通常会得到一个 `502` 上游错误。
2. `kokoro` 的中文音色只适合纯中文，英文音色只适合纯英文。在旧接口 `/api/tts`、`/ws/tts` 里，Kokoro 会**静默过滤掉另一语言的字符**（中文音色会删掉英文，英文音色会删掉中文）。所以**中英混排请直接用 `edge`，或按句拆分后分别调用匹配语言的音色**。
3. `edge` 音色列表来自微软，会随上游变动；不要硬编码全部列表，应按需从 `GET /api/voices` 读取并做兜底。

### 获取音色列表

```http
GET /api/voices
X-API-Key: <密钥>
```

```json
{
  "kokoro": [
    { "id": "zf_xiaoxiao", "name": "晓晓", "gender": "female", "language": "zh" },
    { "id": "am_michael", "name": "Michael", "gender": "male", "language": "en" }
  ],
  "edge": [
    { "id": "zh-CN-XiaoxiaoNeural", "name": "Microsoft Xiaoxiao Online (Natural) - Chinese (Mainland)", "gender": "Female", "locale": "zh-CN" },
    { "id": "zh-CN-liaoning-XiaobeiNeural", "name": "...", "gender": "Female", "locale": "zh-CN-liaoning" },
    { "id": "en-US-AvaNeural", "name": "...", "gender": "Female", "locale": "en-US" }
  ]
}
```

说明：

- `edge` 列表由服务端向微软拉取并缓存（默认 24 小时），上游异常时可能返回旧缓存或**空数组**。如果 `edge` 为空，业务侧应有兜底（稍后重试或使用静态常用音色 ID）。
- 注意字段不同：Kokoro 用 `language`（`zh`/`en`），Edge 用 `locale`（如 `zh-CN`）。

### 常用音色参考

| 场景            | engine   | voice                                                                              |
| ------------- | -------- | ---------------------------------------------------------------------------------- |
| 中文女声（自然）      | `edge`   | `zh-CN-XiaoxiaoNeural`                                                             |
| 中文男声          | `edge`   | 从 `/api/voices` 的 `zh-CN` 中选（如 `zh-CN-YunxiNeural`，以实际列表为准）                        |
| 粤语 / 台湾腔 / 方言 | `edge`   | `zh-HK-HiuGaaiNeural` / `zh-TW-HsiaoChenNeural` / `zh-CN-liaoning-XiaobeiNeural` 等 |
| 英文女声/男声       | `edge`   | `en-US-AvaNeural` / `en-US-AndrewNeural` 等                                         |
| 中文离线女声        | `kokoro` | `zf_xiaoxiao`（晓晓）、`zf_xiaobei`、`zf_xiaoni`、`zf_xiaoyi`                             |
| 中文离线男声        | `kokoro` | `zm_yunjian`、`zm_yunxi`、`zm_yunxia`、`zm_yunyang`                                   |
| 英文离线          | `kokoro` | `af_heart`、`af_bella`…（女） / `am_michael`、`am_adam`…（男）                             |

---

## 4. 五分钟跑通

```bash
export TTS_BASE_URL='https://tts.api.nofuzz.cn'
export TTS_API_KEY='向服务提供方申请的密钥'

# 1) 探活
curl -sS "$TTS_BASE_URL/"

# 2) 合成一段中文 MP3
curl -sS -D /tmp/tts-headers.txt -o /tmp/speech.mp3 \
  -X POST "$TTS_BASE_URL/api/tts" \
  -H "X-API-Key: $TTS_API_KEY" \
  -H "Content-Type: application/json" \
  -H "X-Request-ID: demo-0001" \
  -d '{"text":"欢迎光临，本单已开始配送。","engine":"edge","voice":"zh-CN-XiaoxiaoNeural","speed":1.0}'

# 3) 检查结果
head -n 20 /tmp/tts-headers.txt      # 期望 HTTP 200、Content-Type: audio/mpeg、X-Request-ID
ls -l /tmp/speech.mp3                # 应有明显大于 0 的字节数
```

|                          |                     |
| ------------------------ | ------------------- |
| 也可不加 `-o` 直接管道给播放器：\`... | mpv -`/`ffplay -\`。 |

---

## 5. 接口速查

| 接口                    | 方法   | 鉴权             | 用途                        | 业务是否常用          |
| --------------------- | ---- | -------------- | ------------------------- | --------------- |
| `/`                   | GET  | 免密             | 健康检查、读取 `max_text_length` | 轮询/探活           |
| `/api/auth`           | GET  | 需要             | 验证密钥                      | 联调排查            |
| `/api/voices`         | GET  | 需要             | 音色列表（kokoro + edge）       | 设置页/选音色         |
| `/api/voices/preview` | GET  | 需要             | 试听某音色（内置短句）               | 音色试听按钮          |
| `/api/tts`            | POST | 需要             | 文本 → 流式 MP3               | **主接口**         |
| `/v1/audio/speech`    | POST | 需要（Bearer/Key） | OpenAI 兼容，多格式             | 已有 OpenAI SDK 时 |
| `/ws/tts`             | WS   | 需要（`?key=`）    | 交互式流式 PCM                 | 低延迟逐句播报（进阶）     |
| `/api/logs`           | GET  | 需要（不享受同源豁免）    | 最近服务端日志（脱敏）               | 仅运维排查           |

---

## 6. 核心接口详解

### 6.1 `POST /api/tts`（主接口，返回流式 MP3）

**请求体（JSON）**

| 字段       | 类型      | 必填 | 默认            | 说明                               |
| -------- | ------- | -- | ------------- | -------------------------------- |
| `text`   | string  | 是  | —             | 待合成文本，非空，长度 ≤ `max_text_length`  |
| `engine` | string  | 否  | `kokoro`      | `kokoro` 或 `edge`                |
| `voice`  | string  | 否  | `zf_xiaoxiao` | 对应引擎的音色 ID（见上，**用 edge 时务必显式传**） |
| `speed`  | number  | 否  | `1.0`         | 语速，范围 `0.5`～`3.0`，越界返回 `422`     |
| `ssml`   | boolean | 否  | `false`       | 保留字段；传 `true` 返回 `422`           |

**查询参数**

| 参数         | 默认      | 说明                                                                      |
| ---------- | ------- | ----------------------------------------------------------------------- |
| `download` | `false` | `true` 时响应头带 `Content-Disposition: attachment; filename=tts-output.mp3` |

**成功响应**

- `200`，`Content-Type: audio/mpeg`，`Content-Disposition: inline`，响应体是 MP3 音频流（边合成边返回）。
- 响应头带 `X-Request-ID`：你可以自己在请求头传 `X-Request-ID`（仅 `A-Za-z0-9_.:-`，最长 64 字符），否则服务端生成；失败日志里是同一个 ID，排障时把它带上。

**失败响应**：HTTP 状态码 + JSON `{"detail": ...}`（`422` 校验错误是 FastAPI 的 `{"detail":[{"loc":...,"msg":...}]}` 数组形态）。完整状态码见 [第 8 节](#8-错误码与处理策略)。

**请求示例**

```bash
curl -sS -o out.mp3 -w "HTTP %{http_code}\n" \
  -X POST "$TTS_BASE_URL/api/tts" \
  -H "X-API-Key: $TTS_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"text":"Hello, 欢迎使用语音合成。","engine":"edge","voice":"zh-CN-XiaoxiaoNeural","speed":1.0}'
```


### 6.2 业务后端代理实现（推荐）

链路：`浏览器 → 你的后端 /api/business/tts → TTS-API /api/tts`。

要点：

1. 密钥只放服务端环境变量；
2. **原样透传音频流**，不要先 `await resp.blob()`/`buffer()` 攒完再返回，否则流式播放失效、长文本还会拖到网关超时；
3. 上游错误时把状态码和 `X-Request-ID` 一并返回，方便前端和日志对账；
4. 响应已经开始写出后再失败，HTTP 状态码已无法更改，应**中断连接**而不是正常结束，让客户端能识别截断并重试。

**Node.js（Node 18+，以 Express 路由为例）**

```js
// POST /api/business/tts
// 环境变量：TTS_BASE_URL, TTS_API_KEY（不要写进前端代码或仓库）
const TTS_BASE_URL = process.env.TTS_BASE_URL;
const TTS_API_KEY = process.env.TTS_API_KEY;

export async function businessTts(req, res) {
  const { text, engine = 'edge', voice = 'zh-CN-XiaoxiaoNeural', speed = 1.0 } = req.body ?? {};
  if (typeof text !== 'string' || !text.trim()) {
    return res.status(400).json({ error: 'text is required' });
  }

  const requestId = `biz-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  let upstream;
  try {
    upstream = await fetch(`${TTS_BASE_URL}/api/tts`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': TTS_API_KEY,
        'X-Request-ID': requestId,
      },
      body: JSON.stringify({ text, engine, voice, speed }),
    });
  } catch (err) {
    // 网络错误、DNS、连接超时等：可重试
    return res.status(502).json({ error: 'tts_unreachable', requestId });
  }

  if (!upstream.ok) {
    const detail = await upstream.text();
    return res.status(upstream.status).json({
      error: 'tts_upstream_failed',
      requestId,
      detail: detail.slice(0, 500),
    });
  }

  res.status(200);
  res.setHeader('Content-Type', 'audio/mpeg');
  res.setHeader('X-Request-ID', requestId);
  res.setHeader('Cache-Control', 'private, max-age=3600');

  try {
    for await (const chunk of upstream.body) {
      res.write(Buffer.from(chunk));
    }
    res.end();
  } catch (err) {
    // 上游在 200 之后中断：不要让响应正常结束，客户端会据此判失败
    res.destroy(err);
  }
}
```

**Python（FastAPI / 任意框架均可参考）**

```python
import os
import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse

app = FastAPI()
TTS_BASE_URL = os.environ["TTS_BASE_URL"]
TTS_API_KEY = os.environ["TTS_API_KEY"]


@app.post("/api/business/tts")
async def business_tts(payload: dict):
    text = (payload.get("text") or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="text is required")

    client = httpx.AsyncClient(timeout=httpx.Timeout(connect=5.0, read=300.0, write=30.0, pool=5.0))
    req = client.build_request(
        "POST",
        f"{TTS_BASE_URL}/api/tts",
        headers={"X-API-Key": TTS_API_KEY},
        json={
            "text": text,
            "engine": payload.get("engine", "edge"),
            "voice": payload.get("voice", "zh-CN-XiaoxiaoNeural"),
            "speed": payload.get("speed", 1.0),
        },
    )
    try:
        upstream = await client.send(req, stream=True)
    except httpx.HTTPError:
        await client.aclose()
        raise HTTPException(status_code=502, detail="tts_unreachable")

    if upstream.status_code != 200:
        body = await upstream.aread()
        await upstream.aclose()
        await client.aclose()
        raise HTTPException(status_code=upstream.status_code, detail=body.decode("utf-8", "replace")[:500])

    async def audio_stream():
        try:
            async for chunk in upstream.aiter_bytes():
                yield chunk
        finally:
            await upstream.aclose()
            await client.aclose()

    return StreamingResponse(
        audio_stream(),
        media_type="audio/mpeg",
        headers={"X-Request-ID": upstream.headers.get("x-request-id", "")},
    )
```

**浏览器端调用（简单可靠：拿到完整音频再播）**

```html
<audio id="player" controls></audio>
<script>
  async function speak(text) {
    const resp = await fetch('/api/business/tts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    if (!resp.ok) throw new Error(`TTS 失败: HTTP ${resp.status}`);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const audio = document.getElementById('player');
    const old = audio.src;
    audio.src = url;
    await audio.play().catch(() => {});
    if (old && old.startsWith('blob:')) URL.revokeObjectURL(old);
  }
</script>
```

> 短句（几十字）用 `<audio>` + Blob 最简单；需要在“还在合成时就开始出声”，可在后端把流透传给前端，用 `MediaSource` / Web Audio 增量播放，或改用 WebSocket。浏览器 `<audio src="...">` 直接指向上游 `/api/tts` 不可行，因为无法附加 `X-API-Key` 头；指向你自己的代理地址则可行（可用 Cookie/Session 鉴权）。

### 6.3 OpenAI 兼容接口 `/v1/audio/speech`

适合已有 OpenAI SDK / 智能体框架，不想改代码风格的情况。

```http
POST /v1/audio/speech
Authorization: Bearer <TTS_API_KEY>   （或 X-API-Key）
Content-Type: application/json

{
  "input": "Hello world",
  "model": "edge",
  "voice": "en-US-AvaNeural",
  "speed": 1.0,
  "response_format": "mp3"
}
```

| 字段 | 默认 | 说明 |
|------|------|------|
| `input` | 必填 | 文本，长度 ≤ `max_text_length` |
| `model` | `edge` | 这里其实是**引擎名**：`kokoro` 或 `edge`；传 `tts-1` 等未知值会回退到 `edge` |
| `voice` | 按语言自动选 | 所选引擎的真实音色 ID，或兼容别名 `alloy/coral/echo/fable/onyx/nova/shimmer`（在所选引擎内映射，不覆盖 `model`） |
| `speed` | `1.0` | `0.5`～`3.0` |
| `response_format` | `mp3` | `mp3` / `opus` / `aac` / `flac` / `wav` / `pcm`；不支持的值返回 `400` |
| `stream_format` | `audio` | 只支持二进制 `audio`；`sse` 返回 `400` |
| `instructions` / `lang_code` / `lang` / `language` / `format` | `null` | 传非空值返回 `400`，请留空或用 `response_format` / 显式 `voice` |

输出格式与 MIME：

| `response_format` | `Content-Type` | 文件扩展名 / 说明 |
|-------------------|----------------|--------------------|
| `mp3` | `audio/mpeg` | `.mp3` |
| `opus` | `audio/ogg` | `.opus`，Ogg Opus，单声道 48 kHz |
| `aac` | `audio/aac` | `.aac`，AAC/ADTS |
| `flac` | `audio/flac` | `.flac`，单声道 24 kHz |
| `wav` | `audio/wav` | `.wav`，PCM s16le，单声道 24 kHz |
| `pcm` | `application/octet-stream` | `.pcm`，裸 s16le，单声道 24 kHz |

其他差异：

- 成功响应与所有流开始前的错误都带 `X-Request-ID`。
- 错误体是 OpenAI 形状：`{"error":{"message":"...","type":"...","param":null,"code":"..."}}`。
- `model=kokoro` 时语言脚本检查更严格：中文 Kokoro 音色遇到拉丁字母、英文 Kokoro 音色遇到汉字，会直接 `422` 而不是静默删字符。
- `429` 响应带 `Retry-After: 2`（秒）。
- 未知 JSON 字段会被忽略，不会 `422`，但拼错 `response_format` 之类会悄悄落回默认值，务必自测 payload。

Python SDK 示例：

```python
import os
from openai import OpenAI

client = OpenAI(
    base_url="https://tts.api.nofuzz.cn/v1",
    api_key=os.environ["TTS_API_KEY"],
)
resp = client.audio.speech.create(
    model="edge",                      # 引擎名，不是 tts-1
    voice="zh-CN-XiaoxiaoNeural",
    input="你好，这是 OpenAI 兼容接口。",
    response_format="mp3",
    speed=1.0,
)
resp.write_to_file("out.mp3")
```

### 6.4 WebSocket `/ws/tts`（低延迟逐句播报，进阶）

适合需要“边生成边播、可中途打断”的实时语音场景，例如数字人、实时客服。普通官网朗读建议直接用 REST。

- 连接：`wss://tts.api.nofuzz.cn/ws/tts?key=<密钥>`（浏览器无法为 WS 握手加自定义头）。
- 鉴权失败：握手阶段以关闭码 `1008` 拒绝。
- 协议：客户端发 JSON 请求；服务端回 JSON 控制消息 + 二进制 PCM 帧。

**客户端 → 服务端**

```json
{ "text": "第一句。\n第二句。", "engine": "edge", "voice": "zh-CN-XiaoxiaoNeural", "speed": 1.0 }
```

- 用 `\n` 分隔句子，服务端把每行/每句当作一个合成单元。
- `speed` 越界会被夹取到 `0.5`～`3.0`（不像 REST 那样拒绝）。
- 合成过程中客户端再发任意消息（或关闭连接）即可取消当前请求。

**服务端 → 客户端**

| 消息 | 类型 | 说明 |
|------|------|------|
| `{"type":"start"}` | JSON | 开始处理本次请求 |
| `{"type":"seg","text":"..."}` | JSON | 句子边界标记，对应后续 PCM 的起始位置 |
| 二进制帧 | `ArrayBuffer` | PCM 数据块：24000 Hz、单声道、16 位有符号小端（通常每帧 2048 字节） |
| `{"type":"ping"}` | JSON | 心跳，合成中每 15 秒一次，仅表示连接和合成仍存活 |
| `{"type":"end"}` | JSON | 本次音频发送完毕，连接可复用 |
| `{"type":"error","message":"..."}` | JSON | 请求被拒或合成失败；**不会**再发 `end`，连接仍可复用 |

- 输出是裸 PCM，不是 MP3。前端可用 Web Audio API 播放（`AudioContext` + `AudioBuffer` / `AudioWorklet`），或交给支持裸 PCM 的播放器；需要先跳过 44 字节 WAV 头之类的转换要自己做。
- 业务侧的代理/网关需支持 WebSocket 升级和较长空闲超时，否则会中途断开。
- **安全提醒**：`?key=` 会出现在 URL 中，若穿透/反代/负载均衡记录了访问日志可能泄露密钥。公网业务尽量不要让浏览器直连 `/ws/tts`，由你自己的后端持有密钥并代理/中转，或至少确保链路上所有日志都脱敏。

### 6.5 试听接口

```http
GET /api/voices/preview?engine=edge&voice=zh-CN-XiaoxiaoNeural&speed=1.0
X-API-Key: <密钥>
```

返回 `audio/mpeg`（内置短句，非自定义文本）。用于后台或设置页的“试听音色”按钮。它和 `/api/tts` 共用合成管线与限制（并发、超时同样生效）。

---

## 7. 业务侧最佳实践

### 7.1 文本长度与切分

- 单次请求上限以 `GET /` 返回的 `max_text_length` 为准（当前线上为 100000，但不保证永远不变）。即便限额很大，公网链路和反向代理通常仍有单请求超时，长文也应按段请求。
- 长文（新闻、商品详情、帮助文档）建议在业务侧按**段落或句子**切分，每段控制在 500～2000 字，逐段请求并顺序播放：
  - 既降低首字延迟，也方便失败后只重试失败的那一段；
  - 避免单请求撞上服务端/网关超时。
- 切分规则参考：中文按 `。！？` 切，英文按 `. ! ?` 后跟空格切，换行也可作为边界；切分时保留标点，不要把段落之间的顺序打乱。
- 服务端会自动清理 Markdown（标题、列表、粗体、链接、代码块等标记不会被读出来），并去掉大部分引号。**不要依赖朗读 Markdown 符号**；`ssml: true` 不支持，需要停顿/重音就用换行/标点或拆成多次请求。
- 纯空白、清洗后为空、或选中音色下没有可朗读内容（例如用中文 Kokoro 音色传纯英文，被过滤后为空）会返回 `400`；业务侧提交前 `trim()` 并做非空校验。

### 7.2 缓存（最省钱、最稳的优化）

- 相同文本 + 引擎 + 音色 + 语速生成的音频是稳定的，**强烈建议业务侧缓存**：
  - 缓存键：`sha256(engine + voice + speed + text)`（文本先做统一空白规范化）；
  - 存储：对象存储 / CDN / 业务 Redis + 文件，设置合理 TTL；
  - 命中缓存直接返回，不再请求 TTS-API，既省算力又避免上游抖动。
- 常见可缓存内容：固定提示语（“欢迎光临”“订单已发货”）、FAQ、商品固定卖点、帮助文档。
- **不要缓存失败响应**；`X-Request-ID` 可用于关联日志，但不要作为缓存键。

### 7.3 并发与限流

服务端有并发闸门（具体数值取决于部署配置，默认约 2 路 ffmpeg / 2 路 Kokoro，小主机上可能调到 1）：

- `ffmpeg` 并发满：`POST /api/tts` 快速返回 `429`（不做排队）；`/v1/audio/speech` 也会 `429` 并附 `Retry-After`。
- Kokoro 推理并发满：请求会**排队等待**，队满（等待者超过上限）则显式失败。

业务侧建议：

- 自己控制同时发起的合成请求数（例如全站共享一个 1～2 并发的队列/信号量），不要每个用户点击都无上限并发直打；
- 对 `429` 和 `503` 做有限次退避重试（如 1s、2s、4s，带随机抖动，最多 2～3 次）；
- 对 `400` / `401` / `422` **不要重试**（重试也不会成功，应修正请求或告警）。

### 7.4 超时

- 连接超时：5～10 秒。
- 读取超时：应 ≥ 服务端合成超时配置（本机部署常为 300 秒），并小于你自己网关/负载均衡的超时；业务自己再加一层整体 deadline。
- 如果服务端 `TTS_SYNTHESIS_TIMEOUT_SECONDS` 非 0，合成在期限前未产出/中断会返回 `504`（流开始后则终止传输）。
- 你所在的反向代理/CDN 必须关闭响应缓冲并放大读超时，否则流式 MP3 会要等全部生成完才返回，表现为“卡很久才出声”。

### 7.5 流式响应的正确判断

`POST /api/tts` 返回 `200` 只代表**已经开始流式输出**。之后如果上游或编码出错，服务端无法再把状态码改成 `500/502`，只能中断响应。因此客户端必须：

- 把 HTTP 传输错误、连接被提前关闭、音频时长明显异常视为失败；
- 对“已经播出一半失败”的情况，不要无条件整段重试并紧接着重播，否则会重复朗读；建议按句/段请求，只重试失败段；
- 记录响应头 `X-Request-ID`，与 TTS 服务端日志对齐排查。

### 7.6 音色与引擎选择建议

- 公网面向用户的默认选择：`edge` + 明确的中文/英文音色，并把 `voice` 存成业务配置项，不要散落在代码里。
- 对稳定性要求高、或服务器出网受限的场景：为 `edge` 失败（`502`）准备降级到 `kokoro` 对应语言音色的策略（注意降级后音色不同，混排文本要先切分或改用合适方案）。
- 启动时或定时拉取 `GET /api/voices` 缓存音色列表到业务侧，返回空 `edge` 时保留上次成功结果，避免音色下拉框突然空白。
- 语速：REST 越界直接 `422`，业务侧先夹取到 `0.5`～`3.0` 再发送。

---

## 8. 错误码与处理策略


### 8.1 `POST /api/tts`

错误体为 `{"detail": "..."}`（`422` 为 `{"detail":[{...}]}`）。

| HTTP | 含义 | 业务侧建议 |
|------|------|------------|
| `200` | 音频流开始 | 正常消费；中途断流视为失败 |
| `400` | 文本为空、清洗后为空、或该音色下无可朗读内容 | 不重试，提示用户/修正输入 |
| `401` | 缺失或错误的 API Key | 不重试，检查服务端密钥配置并告警 |
| `413` | 请求体超过大小上限（默认 1 MB） | 不重试，缩短文本 |
| `422` | 字段非法：`speed` 越界、文本超长、未知 Kokoro 音色、把 Kokoro 音色配给 Edge、`ssml=true` 等 | 不重试，修参数；打印 `detail` 便于定位 |
| `429` | `ffmpeg` 并发已满（快速拒绝） | 退避重试（1～2s 起），同时降低业务并发 |
| `500` | Kokoro 本地合成失败 | 可有限重试，持续失败则告警/降级到 Edge |
| `502` | Edge 上游合成失败（尚未产生任何音频时的重试已由服务端做完） | 可有限重试或降级到 Kokoro；检查服务器出网 |
| `503` | 引擎未就绪（启动中/预热/ffmpeg 缺失） | 退避重试，等待探活恢复 |
| `504` | 合成超时 | 可有限重试；长文本先切短 |

### 8.2 `POST /v1/audio/speech`

错误体为 `{"error":{"message","type","param","code"}}`，流开始前的所有错误都带 `X-Request-ID`。

| HTTP | `code` 示例 | 说明 |
|------|-------------|------|
| `400` | `invalid_request` | 空输入/清洗后为空、不支持的 `response_format`/`stream_format`、非空 `instructions`/`lang*`/`format` 等 |
| `401` | `invalid_api_key` | 密钥缺失或错误（在路由与 body 校验之前） |
| `404` / `405` | `not_found` / `method_not_allowed` | 路径或方法不对 |
| `422` | `invalid_request` | 字段值非法、音色不存在/与引擎不匹配、Kokoro 语言脚本不匹配 |
| `429` | `rate_limit_exceeded` | `ffmpeg` 并发满，带 `Retry-After: 2` |
| `500` | `synthesis_failed` | Kokoro 本地失败 |
| `502` | `upstream_error` | Edge 上游失败 |
| `503` | `engine_not_ready` | 引擎未就绪 |
| `504` | `timeout` | 合成超时 |

### 8.3 WebSocket

- 握手鉴权失败：关闭码 `1008`。
- 业务错误通过 `{"type":"error","message":"..."}` 下发（如缺 `text`、超长、未知引擎/音色、合成失败、超时），此时不会发 `end`，连接仍可继续发下一次请求。

### 8.4 排障建议

请求失败时把这三样一起记日志：**HTTP 状态码 + 响应体 `detail`/`error.message` + `X-Request-ID`**，然后让运维用同一个 `X-Request-ID` 查服务端日志（`docker logs tts-api`，或带密钥的 `GET /api/logs?limit=200`）。

---

## 9. 常见坑清单

1. **用 `edge` 却省略 `voice`**：会沿用默认 `zf_xiaoxiao` → Edge 不认这个音色 → `502`。**engine 和 voice 永远成对传。**
2. **中英混排丢字**：`/api/tts` 用 Kokoro 中文音色会删掉英文、英文音色会删掉中文。混排用 `edge` 或按语言分段；`/v1` 用 Kokoro 遇到不匹配文字会直接 `422`。
3. **把 `TTS_API_KEY` 写进前端**：等于公开密钥。走业务后端代理，前端只调你自己的接口。
4. **看 `200` 就当成功率 100%**：流开始后的失败只能靠传输中断判断，务必捕获截断并配合 `X-Request-ID`。
5. **先缓冲完整音频再透传给前端**：流式优势全没了，长文本还会撞网关超时；代理时应逐块 `pipe`。
6. **缓存键漏了 `engine`/`voice`/`speed`**：换音色或语速后拿到旧音频。缓存键必须包含所有影响输出的参数。
7. **用浏览器 `Origin` 免密**：同源豁免只针对自带 UI 页面，业务站点的域名不属于同源，也绝对不要依赖它做安全边界。
8. **硬编码 `max_text_length=100000`**：当前线上确实是 100000，但该值由服务方配置决定、可能调整，务必按 `GET /` 返回值取。
9. **忽略 `edge` 音色列表为空**：微软上游异常时 `/api/voices` 可能返回 `edge: []`，业务侧需有上次成功缓存或兜底音色。
10. **代理/网关默认 60s 超时且开启响应缓冲**：长文本会 504 或“很久才出声”，部署侧需按 `DEPLOY_1PANEL.md` 关闭缓冲、放大超时。
11. **对 `400/401/422` 做重试**：没有意义；只对网络错误、`429`、`500`、`502`、`503`、`504` 做有限退避重试。
12. **把 `model` 当成 OpenAI 模型名**：`/v1` 里 `model` 是引擎名（`edge`/`kokoro`），传 `tts-1` 会回退 `edge`，`speed` 范围是 `0.5`～`3.0`，不支持 `sse` 和指令控制。

---

## 10. 上线前检查清单（业务侧）

- [ ] 密钥只在业务后端环境变量/密钥管理中，未出现在前端代码、仓库、日志、工单
- [ ] 公网只走 HTTPS；业务后端到 TTS-API 的链路也尽量走 HTTPS 或内网
- [ ] 业务后端已代理 `/api/tts` 并逐块透传，未整段缓冲
- [ ] 已配置合理的连接/读取超时，代理层关闭响应缓冲
- [ ] 已实现缓存（文本+引擎+音色+语速 → 音频）与失败不缓存
- [ ] 已实现并发上限与对 `429/5xx` 的有限退避重试（带抖动）
- [ ] 前端输入长度限制取自 `GET /` 的 `max_text_length`
- [ ] 长文本按段/句切分并逐段请求
- [ ] `engine` 与 `voice` 成对配置，混排文本走 `edge` 或分段
- [ ] 日志记录 `X-Request-ID`，并透出给前端用于反馈
- [ ] 若采用浏览器直连：已评估密钥暴露风险；当前线上跨域虽为 `*`，仍建议把业务站点域名报给服务方备案，以便将来收紧白名单时不受影响
- [ ] 若采用 WebSocket：业务网关支持 Upgrade 与长空闲超时，且确认 `?key=` 不会被日志记录

---

## 11. 最小联调脚本

一个不依赖第三方库的 Python 冒烟测试，用于接入前快速确认地址、密钥、音色、音频都通：

```python
import json
import os
import urllib.request

BASE = os.environ["TTS_BASE_URL"].rstrip("/")
KEY = os.environ["TTS_API_KEY"]


def call(path, payload=None):
    headers = {"X-API-Key": KEY}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status, dict(resp.headers), resp.read()


status, _, body = call("/")  # GET /
print("health:", status, body.decode("utf-8"))

status, headers, audio = call(
    "/api/tts",
    {"text": "你好，这是联调测试。", "engine": "edge", "voice": "zh-CN-XiaoxiaoNeural", "speed": 1.0},
)
print("tts:", status, headers.get("X-Request-ID"), headers.get("Content-Type"), len(audio), "bytes")
with open("smoke.mp3", "wb") as f:
    f.write(audio)
```

预期输出：健康检查 `200` 且 `"ready": true`；合成返回 `200`、`Content-Type: audio/mpeg`、音频字节数大于 0。

---

## 12. FAQ

**Q：API Key 在哪里申请？**
A：向服务提供方（接口负责人）申请，没有自助注册入口，也不会在页面上公开。拿到密钥后只放业务后端环境变量，可先用 `GET /api/auth` 带 `X-API-Key` 验证是否有效。

**Q：线上地址是 `https://tts.api.nofuzz.cn/index.html`，API 也调这个地址吗？**
A：`/index.html` 只是自带的网页 UI；程序调用用同一域名下的接口即可，Base URL 为 `https://tts.api.nofuzz.cn`，例如 `POST https://tts.api.nofuzz.cn/api/tts`。

**Q：必须用 `/v1` 还是 `/api/tts`？**
A：业务网站直接对接推荐 `/api/tts`（MP3 流，字段简单）；已有 OpenAI SDK/智能体再选 `/v1`。

**Q：`edge` 失败了怎么办？**
A：服务端已在“尚未产出任何音频前”自动重试（默认 2 次）。仍失败会返回 `502`；业务侧可有限重试、稍后重试，或降级到 `kokoro`（注意混排文本和音色差异）。

**Q：为什么我 `POST /api/tts` 传了 `engine: "edge"` 还是 502？**
A：大概率没传 `voice`，默认 `zf_xiaoxiao` 被发给了 Edge。显式传一个 Edge 音色 ID。

**Q：能不能把 MP3 地址直接给 `<audio src>`？**
A：`/api/tts` 是 POST 且需要 `X-API-Key`，`<audio>` 直接带不了。让业务后端提供 GET（或 Cookie/Session 鉴权的）代理地址。

**Q：`/api/tts` 返回 429 但没有 `Retry-After`？**
A：仅 `/v1` 的 429 固定带 `Retry-After: 2`；`/api/tts` 请自行按 1～2 秒起始做指数退避并加抖动。

**Q：需要支持多少种音频格式？**
A：业务播放 MP3 就够了；需要 WAV/PCM/Opus/AAC/FLAC 时用 `/v1/audio/speech` 的 `response_format`。

**Q：返回的 `status` 文案（`v0.12 engine running`）可以当版本判断吗？**
A：不要依赖该文案做逻辑判断，只判断 HTTP 状态码与 `ready` 字段。
