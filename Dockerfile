# Multi-stage build for CloudDock (zero-CGO static binary for NAS/Docker)
FROM golang:1.27-alpine AS builder

ARG VERSION=0.3.0

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN VER="${VERSION#v}" && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X github.com/PXSYS13/clouddock/internal/config.Version=${VER}" \
    -o /out/clouddock ./cmd/clouddock

FROM alpine:3.21
LABEL org.opencontainers.image.title="CloudDock" \
      org.opencontainers.image.description="Бесплатный Центр Бэкапов и мульти-облачной синхронизации (26 хранилищ, 44 пресета, E2EE, Zstd, Union, NAS, ноль телеметрии)" \
      org.opencontainers.image.source="https://github.com/PXSYS13/clouddock" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 1000 clouddock && \
    mkdir -p /data /logs && \
    chown -R clouddock:clouddock /data /logs

USER clouddock
WORKDIR /home/clouddock
COPY --from=builder /out/clouddock /usr/local/bin/clouddock

VOLUME ["/data", "/logs"]
EXPOSE 8090

ENTRYPOINT ["/usr/local/bin/clouddock"]
CMD ["serve", "--addr", "0.0.0.0:8090", "--lan", "--data-dir", "/data", "--log-dir", "/logs", "--no-browser"]
