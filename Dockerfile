FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build

ARG TARGETOS TARGETARCH

WORKDIR /src

COPY go.mod *.go ./
RUN go test ./...
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/prometheus-wireguard-exporter .

FROM alpine:3.24

RUN apk add --no-cache ca-certificates wireguard-tools-wg

COPY --from=build /out/prometheus-wireguard-exporter /usr/local/bin/

# Runs as root: reading host interfaces needs NET_ADMIN, which Docker does not
# grant to other users. The Compose files drop all capabilities not required.
EXPOSE 9586

ENTRYPOINT ["/usr/local/bin/prometheus-wireguard-exporter"]
