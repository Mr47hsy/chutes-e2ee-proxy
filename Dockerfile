# =============================================================================
# E2EE Local Proxy - default image: Debian bookworm (glibc). Two stages, no
# external sources, no certificates.
#
#   docker build --platform linux/amd64 -t e2ee-proxy .      (or ./build.sh)
#
# Build args:
#   MLKEM_BACKEND   pqclean-ml-kem-768 (default, FIPS 203) | kyber-r3
#                   (see native/mlkem/README.md before changing this)
#   OPENRESTY_TAG   runtime image tag
#   PLATFORM        linux/amd64 by default (x86 is the deployment target);
#                   ./build.sh --platform linux/arm64 for native Apple Silicon tests
#
# Why Debian: 109 MB vs 182 MB for the Alpine variant (the official Alpine
# OpenResty image bundles gd/geoip/libxslt and its own OpenSSL), glibc, full
# debugging tools. OpenResty publishes no Debian 13 (trixie) image; bookworm
# is the newest Debian variant. Dockerfile.alpine is the musl alternative
# (./build.sh --alpine).
# =============================================================================

ARG MLKEM_BACKEND=pqclean-ml-kem-768
ARG OPENRESTY_TAG=1.31.1.1-bookworm
ARG PLATFORM=linux/amd64

# ---------------------------------------------------------------------------
# Stage 1: native crypto library
# ---------------------------------------------------------------------------
FROM --platform=${PLATFORM} debian:bookworm-slim AS native-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc libc6-dev libssl-dev zlib1g-dev binutils bash \
    && rm -rf /var/lib/apt/lists/*

ARG MLKEM_BACKEND
COPY native/ /build/native/
RUN cd /build/native \
    && CC=gcc OUT_DIR=/out MLKEM_BACKEND="$MLKEM_BACKEND" ./build.sh --selftest

# ---------------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------------
FROM --platform=${PLATFORM} openresty/openresty:${OPENRESTY_TAG}

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates openssl libssl3 zlib1g curl libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

COPY --from=native-builder /out/libe2ee_proxy.so /usr/local/openresty/lib/libe2ee_proxy.so
RUN ldd /usr/local/openresty/lib/libe2ee_proxy.so \
    && ! ldd /usr/local/openresty/lib/libe2ee_proxy.so | grep -q "not found"

COPY lua/ /usr/local/openresty/lua/
COPY conf/nginx.conf.template conf/locations.inc.template conf/tdx_measurements.json /usr/local/openresty/nginx/conf/
COPY entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh \
    && groupadd --system e2ee \
    && useradd --system --gid e2ee --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin e2ee \
    && setcap 'cap_net_bind_service=+ep' /usr/local/openresty/nginx/sbin/nginx \
    && mkdir -p /usr/local/openresty/nginx/logs \
    && chown -R e2ee:e2ee /usr/local/openresty/nginx/logs

USER e2ee

RUN /entrypoint.sh --check

EXPOSE 443 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsk https://127.0.0.1/health >/dev/null || exit 1

CMD ["/entrypoint.sh"]
