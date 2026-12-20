# syntax=docker/dockerfile:1
# The builder always runs on the build host's native platform and cross-compiles
# for the target, so multi-arch builds never run the Go compiler under QEMU.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags="-s -w -X github.com/snapd-cloud/snapd/internal/cli.Version=${VERSION}" \
      -o /out/snapd-cli ./cmd/snapd-cli

FROM alpine:3.21
ARG VERSION=dev
LABEL org.opencontainers.image.title="snapd" \
      org.opencontainers.image.description="snapd: headless SNAP BI crypto daemon & KMS vault" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 snapd
WORKDIR /app
COPY --from=builder /out/snapd-cli /usr/local/bin/snapd-cli
COPY --chown=snapd:snapd --from=builder /src/presets /app/presets
RUN chmod -R a+rX /app/presets
ENV SNAP_PRESETS_DIR=/app/presets/banks
USER snapd
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/snapd-cli"]
CMD ["serve"]
