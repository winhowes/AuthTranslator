# syntax=docker/dockerfile:1
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN addgroup -S app && adduser -S -G app app
WORKDIR /app
COPY authtranslator .
USER app
EXPOSE 8080
HEALTHCHECK CMD wget -qO- http://localhost:8080/_at_internal/healthz || exit 1
ENTRYPOINT ["./authtranslator"]
