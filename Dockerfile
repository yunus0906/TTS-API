# syntax=docker/dockerfile:1
#
# TTS-API 生产镜像（1Panel / 国内网络环境）
# 基础镜像沿用已下载的 python:3.12.15，构建时不再拉取基础层。

FROM python:3.12.15

# 构建期参数，默认全部走国内源；网络可直连官方源时把对应 build-arg 传空即可。
ARG APT_MIRROR=mirrors.aliyun.com
ARG PIP_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple
ARG HF_MIRROR=https://hf-mirror.com

# HF_HOME 指向挂载卷目录：Kokoro 权重落在 models/，容器重建不用重新下载。
# HF_ENDPOINT 让 huggingface_hub 走镜像站，否则国内首次启动会卡在权重下载。
ENV HF_HOME=/app/models \
    HF_ENDPOINT=${HF_MIRROR} \
    PYTHONUNBUFFERED=1 \
    MAX_TEXT_LENGTH=100000

# ffmpeg 是合成链路的硬依赖（app.py 的就绪检查会校验它存在与否）；
# espeak-ng 是 misaki 英文 G2P 的兜底音素器；libsndfile1 供 soundfile 读写。
RUN if [ -n "${APT_MIRROR}" ] && [ -f /etc/apt/sources.list.d/debian.sources ]; then \
        sed -i "s|deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    elif [ -n "${APT_MIRROR}" ] && [ -f /etc/apt/sources.list ]; then \
        sed -i "s|deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list; \
    fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg espeak-ng libsndfile1 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 依赖单独成层：只改代码时不会重装 torch（这一步是构建耗时的大头）。
# requirements.txt 自带 --extra-index-url https://download.pytorch.org/whl/cpu。
COPY requirements.txt .
RUN pip install --no-cache-dir -i ${PIP_INDEX} -r requirements.txt

# misaki 的英文 G2P 首次运行会调用 spacy.cli.download() 去 GitHub 取 en_core_web_sm，
# 国内必然被重置（ConnectionResetError 104）。这里改为安装预置在 vendor/ 的 wheel，
# 把这条联网依赖彻底去掉。wheel 缺失时直接让构建失败，避免拖到运行期才暴露。
# 注意：pip 会校验 wheel 文件名，必须是 en_core_web_sm-<版本>-py3-none-any.whl 这种形式，
# 改名成 en_core_web_sm.whl 会报 "is not a valid wheel filename"，所以这里用通配匹配。
COPY vendor/ /app/vendor/
RUN WHEEL="$(ls /app/vendor/en_core_web_sm-*.whl 2>/dev/null | head -n 1)" \
 && if [ -z "$WHEEL" ]; then \
        echo "ERROR: 缺少 vendor/en_core_web_sm-*.whl —— misaki 英文 G2P 必需，国内无法直连 GitHub 下载。" >&2; \
        exit 1; \
    fi \
 && echo "installing ${WHEEL}" \
 && pip install --no-cache-dir --no-deps "${WHEEL}"

COPY app.py admin_store.py admin_routes.py index.html api.html admin.html style.css favicon.ico ./

EXPOSE 8880

# 关闭 Uvicorn access log：浏览器 WebSocket 鉴权使用 ?key=，不能把查询密钥写进日志。
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8880", "--no-access-log"]
