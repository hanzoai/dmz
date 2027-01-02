# Hanzo DMZ — hardened public DMZ plane speaking Pure-PQ hanzozt (zt:// / zap+pq://)
# into hanzo-edge / hanzo-ingress with pluggable edge drivers (cloudflare, direct,
# ngrok, tailscale) and fail-closed --zt-only lockdown.
ARG TARGETOS=linux
ARG TARGETARCH=amd64
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=2027.1.2
ARG BUILD_TIME=unknown

ENV GO111MODULE=on \
    CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH} \
    GOTOOLCHAIN=local \
    CONTAINER_BUILD=1

WORKDIR /src

COPY go.mod go.sum ./
COPY .ci/dmz-go-env.sh .ci/
# Prefetch the Factory pins. Build resolves only the target graph.
RUN . .ci/dmz-go-env.sh && go mod download github.com/hanzozt/sdk-golang github.com/hanzozt/transport/v2

COPY . .

RUN . .ci/dmz-go-env.sh && go build -mod=readonly -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION} -X main.BuildTime=${BUILD_TIME} -X github.com/cloudflare/cloudflared/metrics.Runtime=virtual" \
    -o /out/dmz ./cmd/dmz && go mod verify

FROM oci.hanzo.ai/hanzoai/os:static

LABEL org.opencontainers.image.source="https://git.hanzo.ai/hanzoai/dmz" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Hanzo hardened public DMZ plane with Pure-PQ hanzozt (zt://) + ZAP origin dialer"

COPY --from=builder --chown=1000:1000 /out/dmz /usr/local/bin/dmz

USER 1000:1000

ENV NO_AUTOUPDATE=true

ENTRYPOINT ["/usr/local/bin/dmz"]
CMD ["version"]
