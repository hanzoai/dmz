# Hanzo DMZ — hardened public DMZ plane speaking Pure-PQ hanzozt (zt:// / zap+pq://)
# into hanzo-edge / hanzo-ingress with pluggable edge drivers (cloudflare, direct,
# ngrok, tailscale) and fail-closed --zt-only lockdown.
ARG TARGETOS=linux
ARG TARGETARCH=amd64
FROM golang:1.27.1 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=2026.12.3
ARG BUILD_TIME=unknown

ENV GO111MODULE=on \
    CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH} \
    GOTOOLCHAIN=local \
    CONTAINER_BUILD=1

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION} -X main.BuildTime=${BUILD_TIME} -X github.com/cloudflare/cloudflared/metrics.Runtime=virtual" \
    -o /out/dmz ./cmd/dmz

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.source="https://github.com/hanzoai/dmz" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Hanzo hardened public DMZ plane with Pure-PQ hanzozt (zt://) + ZAP origin dialer"

COPY --from=builder --chown=65532:65532 /out/dmz /usr/local/bin/dmz

USER 65532:65532

ENV NO_AUTOUPDATE=true \
    DMZ_ZT_ONLY=true

ENTRYPOINT ["/usr/local/bin/dmz"]
CMD ["version"]
