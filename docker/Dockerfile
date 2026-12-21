ARG RUST_IMAGE=rust:1.100.1-slim-bookworm
FROM ${RUST_IMAGE} AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates cmake curl xz-utils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /usr/src/app

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .bazelrc .bazelversion .bazel-checksums BUILD.bazel MODULE.bazel MODULE.bazel.lock ./
COPY .shared/install-ci-bazel.sh .shared/build-bazel-release.sh ./.shared/
RUN bash .shared/install-ci-bazel.sh /usr/local/bin/bazel
COPY .release-please-manifest.json .bazel-release build.rs ./
COPY src ./src
ARG GAT_BAZEL_TEST_TARGETS=//:keymint_test
ARG GAT_BAZEL_CLIPPY=1
ARG GAT_BAZEL_DISK_CACHE
RUN --mount=type=cache,id=gat-bazel-disk-v1,target=/var/cache/gat-bazel \
    --mount=type=secret,id=gat_bazel_cache_rc \
    --mount=type=secret,id=gat_bazel_cache_ca,target=/etc/bazel-cache/ca.crt \
    bash .shared/build-bazel-release.sh /out

FROM debian:bookworm-slim

LABEL org.opencontainers.image.source="https://github.com/jr200-labs/keymint"
LABEL org.opencontainers.image.description="keymint — GitHub App installation token broker"
LABEL org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 keymint \
    && useradd --uid 1000 --gid keymint --no-create-home --shell /usr/sbin/nologin keymint

COPY --from=builder /out/keymint /usr/local/bin/keymint

USER keymint
RUN ["/usr/local/bin/keymint", "version"]
ENTRYPOINT ["/usr/local/bin/keymint"]
CMD ["serve"]
