# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -ldflags="-s -w" -o /backhaul .

# ---

FROM alpine:3.20

# ca-certificates: required for WSS/WSSMUX TLS connections
RUN apk add --no-cache ca-certificates

COPY --from=builder /backhaul /usr/local/bin/backhaul

VOLUME ["/etc/backhaul"]

ENTRYPOINT ["backhaul"]
CMD ["-c", "/etc/backhaul/config.toml"]
