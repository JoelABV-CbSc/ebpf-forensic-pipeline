# ── Build stage ────────────────────────────────────────────────────────────────
FROM golang:1.22-alpine AS builder

RUN apk add --no-cache ca-certificates

WORKDIR /app
COPY go.mod go.sum* ./
RUN go mod download

COPY main.go .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -o forensic-agent .

# ── Runtime stage ──────────────────────────────────────────────────────────────
# Imagen mínima: binario estático + certificados CA (para TLS contra S3/AWS)
FROM debian:stable-slim

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /app/forensic-agent /forensic-agent

ENTRYPOINT tail -n 0 -F /var/log/tetragon/tetragon.log | /forensic-agent
