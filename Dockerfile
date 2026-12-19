FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/alcatraz ./cmd/alcatraz
RUN mkdir -p /out/var-lib-alcatraz && chown 65532:65532 /out/var-lib-alcatraz

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/alcatraz /usr/local/bin/alcatraz
COPY --from=builder --chown=65532:65532 /out/var-lib-alcatraz /var/lib/alcatraz
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/alcatraz"]
