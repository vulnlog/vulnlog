# Digest-pinned so Dependabot can see the base image; the tag alone never moves.
FROM alpine:latest@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

COPY build/native/nativeCompile/vulnlog /usr/local/bin/vulnlog

RUN addgroup -g 1000 vulnlog && adduser -u 1000 -G vulnlog -D vulnlog && apk add --no-cache gcompat
USER vulnlog
WORKDIR /work

ENTRYPOINT ["vulnlog"]
