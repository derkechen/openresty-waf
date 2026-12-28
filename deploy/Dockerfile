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

# ---- 后端:编译 Go(内嵌刚构建好的 dist),CGO 关闭以适配 modernc/sqlite ----
FROM golang:1.24-alpine AS build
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
COPY nginx /opt/om/nginx
RUN mkdir -p /opt/om/data

# 34567=管理后台(OM),80/443=OpenResty 数据面(含已并入的 WAF 规则)。
EXPOSE 34567 80 443
VOLUME ["/opt/om/data", "/opt/om/acme", "/opt/om/nginx/logs"]
ENTRYPOINT ["/opt/om/oms"]
CMD ["-s", "run"]
