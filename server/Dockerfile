ARG GO_VERSION=1.27.3
FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/zclip-server ./cmd/zclip-server

FROM alpine:3.22
RUN addgroup -S zclip && adduser -S -G zclip -u 10001 zclip \
    && mkdir -p /data && chown zclip:zclip /data
COPY --from=build /out/zclip-server /usr/local/bin/zclip-server
USER zclip
ENV ZCLIP_HTTP_ADDR=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["zclip-server"]
