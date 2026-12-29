# syntax=docker/dockerfile:1
# openresty-waf 控制面单镜像:OM(Go)+ 内嵌统一前端 + OM 自身 OpenResty(已并入 uuWAF 开源规则引擎)。
# 全 SQLite、无 MySQL。构建上下文须为仓库根目录(docker build -f deploy/Dockerfile .)。

# ---- 前端:构建统一后台 SPA,输出到 frontend/dist 供 go:embed ----
FROM node:22-alpine AS web
WORKDIR /src
COPY frontend/web/package.json frontend/web/package-lock.json* ./frontend/web/
RUN cd frontend/web && npm install
COPY frontend/web ./frontend/web
RUN cd frontend/web && npm run build

# ---- lego:ACME 证书签发 CLI(原 OM 安装器随 om.tgz 捆绑,此处显式下载) ----
FROM alpine:3.21 AS lego
ARG TARGETARCH
ENV LEGO_VER=v4.23.0
RUN apk add --no-cache curl ca-certificates && \
    curl -sSL "https://github.com/go-acme/lego/releases/download/${LEGO_VER}/lego_${LEGO_VER}_linux_${TARGETARCH}.tar.gz" \
    | tar xz -C /tmp && \
    mv /tmp/lego /lego-bin

# ---- anubis:人机验证引擎(PoW 挑战,subrequest 模式) ----
# 取源顺序(方案 §9.1):**release tarball 为主 + go install 为兜底**,两条都失败也不让
# 镜像构建断掉 —— 与上面 libmaxminddb 的 best-effort 先例一致。运行期 pkg/anubis 会因
# os.Stat(/opt/om/bin/anubis) 失败而报 installed=false,UI 明确提示人机验证不可用。
#
# 资产名已实测 GitHub Releases API(v1.29.1):**文件名里的版本号不带 v 前缀**,且二进制
# 不在 tar 根目录,而在 anubis-<ver>-linux-<arch>/bin/anubis(同包还带 doc/data/** 官方
# bot 规则,但 (data)/ 在 Anubis 内是 go:embed 的 FS,运行期不需要这些文件)。
# 官方镜像路径为 ghcr.io/techarohq/anubis:<ver> 的 /ko-app/anubis,需要时可手动
# COPY --from 替换本阶段(代价:拉不到 GHCR 时构建直接失败,故不作主路径)。
FROM alpine:3.21 AS anubis
ARG TARGETARCH
ARG ANUBIS_VER=v1.29.1
# 两个 RUN 各自 best-effort(失败只记日志不退出),保证取源链路不会卡住整个镜像构建。
RUN mkdir -p /out && \
    apk add --no-cache curl ca-certificates tar gzip || true; \
    v="${ANUBIS_VER#v}"; d="anubis-${v}-linux-${TARGETARCH}"; \
    if curl -fsSL --retry 2 "https://github.com/TecharoHQ/anubis/releases/download/${ANUBIS_VER}/${d}.tar.gz" -o /tmp/a.tgz \
       && tar xzf /tmp/a.tgz -C /tmp && mv "/tmp/${d}/bin/anubis" /out/anubis; then \
      echo "[anubis] baked from release tarball ${ANUBIS_VER}/${TARGETARCH}"; \
    else \
      echo "[anubis] release tarball unavailable, will try go install"; \
    fi
RUN if [ ! -f /out/anubis ]; then \
      apk add --no-cache go git >/dev/null 2>&1 && \
      GOBIN=/out go install "github.com/TecharoHQ/anubis/cmd/anubis@${ANUBIS_VER}" || \
      echo "[anubis] WARNING: no binary, human verification disabled at runtime"; \
    fi; \
    mkdir -p /out; chmod 0755 /out/anubis 2>/dev/null || true; \
    ls -l /out

# ---- 后端:编译 Go(内嵌刚构建好的 dist),CGO 关闭以适配 modernc/sqlite ----
FROM golang:1.25-alpine AS build
RUN apk add --no-cache git
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/frontend/dist ./frontend/dist
ENV CGO_ENABLED=0 GOOS=linux
RUN go build -trimpath -ldflags "-s -w" -o /out/oms .

# ---- 运行期:OpenResty 基础镜像(含 lua-resty/cjson 等) ----
FROM openresty/openresty:alpine AS runtime
# oms 约定从可执行文件同目录推导 data/ 与 nginx/,并将 openresty 视为 /usr/bin/openresty。
RUN ln -sf /usr/local/openresty/bin/openresty /usr/bin/openresty
# libmaxminddb:om.lua 的 GeoIP 统计依赖(ffi 加载 libmaxminddb.so)。属可选能力,
# 装不上也不应让镜像构建失败(运行期已对 init_worker pcall 兜底),故 best-effort。
RUN apk add --no-cache libmaxminddb || echo "libmaxminddb unavailable; GeoIP stats disabled"
WORKDIR /opt/om
COPY --from=build /out/oms /opt/om/oms
COPY --from=lego /lego-bin /opt/om/lego
# 人机验证引擎:与 db.AnubisConfig 的 defaultBinary()(= util.RootDir + "bin/anubis")对齐。
# 源阶段可能没拿到二进制(best-effort),因此这里用 sh 判定而不是裸 COPY ——
# 裸 COPY 一个不存在的文件会让构建失败。
COPY --from=anubis /out /tmp/anubis-stage
COPY nginx /opt/om/nginx
RUN mkdir -p /opt/om/data /opt/om/bin && \
    if [ -f /tmp/anubis-stage/anubis ]; then \
      mv /tmp/anubis-stage/anubis /opt/om/bin/anubis && chmod 0755 /opt/om/bin/anubis && \
      /opt/om/bin/anubis --version 2>&1 | head -n 1 || true; \
    else \
      echo "[anubis] no binary in image; 后台「系统设置 → 人机验证」会显示未安装"; \
    fi; \
    rm -rf /tmp/anubis-stage

# 34567=管理后台(OM),80/443=OpenResty 数据面(含已并入的 WAF 规则)。
EXPOSE 34567 80 443
VOLUME ["/opt/om/data", "/opt/om/acme", "/opt/om/nginx/logs"]
ENTRYPOINT ["/opt/om/oms"]
CMD ["-s", "run"]
