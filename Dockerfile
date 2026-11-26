# Multi-stage build for CloudDock (zero-CGO static binary for NAS/Docker)
FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/clouddock ./cmd/clouddock

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 1000 clouddock

USER clouddock
WORKDIR /home/clouddock
COPY --from=builder /out/clouddock /usr/local/bin/clouddock

VOLUME ["/data", "/logs"]
EXPOSE 8090

ENTRYPOINT ["/usr/local/bin/clouddock"]
CMD ["--addr", "0.0.0.0:8090", "--data-dir", "/data", "--log-dir", "/logs", "--no-browser"]
