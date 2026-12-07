# syntax=docker/dockerfile:1

# Pinned by digest so a rebuild cannot pick up a different image under the
# same tag; Dependabot proposes digest bumps (.github/dependabot.yml).
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder
WORKDIR /build

RUN apk add --no-cache ca-certificates tzdata \
  && addgroup -S app && adduser -S app -G app \
  && mkdir -p /data && chown app:app /data

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
  go build -trimpath -ldflags="-s -w" -o /out/vmhq-mcp ./cmd/vmhq-mcp

FROM scratch
WORKDIR /app

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /etc/group /etc/group
COPY --from=builder --chown=app:app /data /app/data
COPY --from=builder /out/vmhq-mcp /app/vmhq-mcp

ENV MCP_PORT=3010
ENV GOMEMLIMIT=64MiB

USER app

EXPOSE 3010
ENTRYPOINT ["/app/vmhq-mcp"]
