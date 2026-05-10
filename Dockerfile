# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /backhaul .

# ---

FROM alpine:3.20

# ca-certificates: required for WSS/WSSMUX TLS connections
RUN apk add --no-cache ca-certificates

COPY --from=builder /backhaul /usr/local/bin/backhaul

VOLUME ["/etc/backhaul"]

ENTRYPOINT ["backhaul", "-c", "/etc/backhaul/config.toml"]
