# Runtime image for Ferryman. The binaries are built by .github/workflows/release.yml
# (static musl, dashboard embedded) and copied in as dist/ferryman-<arch>.
#
# Local build:
#   cargo zigbuild --release --target x86_64-unknown-linux-musl
#   mkdir -p dist && cp target/x86_64-unknown-linux-musl/release/ferryman dist/ferryman-amd64
#   docker build -t ferryman .

# alpine ships the Mozilla CA bundle (ca-certificates-bundle) in its base image.
FROM alpine:3 AS base
RUN mkdir -p /data

FROM scratch
ARG TARGETARCH
# rustls reads the system roots to verify api.github.com.
COPY --from=base /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=base --chown=65534:65534 /data /data
COPY --chmod=0755 dist/ferryman-${TARGETARCH} /ferryman

USER 65534:65534
VOLUME /data
EXPOSE 8080
ENV FERRYMAN_LISTEN=0.0.0.0:8080 \
    FERRYMAN_DB_PATH=/data/ferryman.db \
    FERRYMAN_JSON_LOGS=true
ENTRYPOINT ["/ferryman"]
CMD ["serve"]
