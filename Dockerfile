FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/cell ./cmd/cell
RUN mkdir -p /out/var-lib-alcatraz && chown 65532:65532 /out/var-lib-alcatraz

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/cell /usr/local/bin/cell
COPY --from=builder --chown=65532:65532 /out/var-lib-alcatraz /var/lib/alcatraz
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/cell", "version"]
ENTRYPOINT ["/usr/local/bin/cell"]
