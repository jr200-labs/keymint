ARG RUST_IMAGE=rust:1.100.1-slim-bookworm
FROM ${RUST_IMAGE} AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates cmake curl xz-utils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /usr/src/app

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .bazelrc .bazelversion .bazel-checksums BUILD.bazel MODULE.bazel MODULE.bazel.lock ./
COPY scripts/install-ci-bazel.sh /tmp/install-ci-bazel.sh
RUN bash /tmp/install-ci-bazel.sh /usr/local/bin/bazel
COPY .release-please-manifest.json build.rs ./
COPY src ./src
RUN bazel --batch build --compilation_mode=opt //:keymint

FROM debian:bookworm-slim

LABEL org.opencontainers.image.source="https://github.com/jr200-labs/keymint"
LABEL org.opencontainers.image.description="keymint — GitHub App installation token broker"
LABEL org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 keymint \
    && useradd --uid 1000 --gid keymint --no-create-home --shell /usr/sbin/nologin keymint

COPY --from=builder /usr/src/app/bazel-bin/keymint /usr/local/bin/keymint

USER keymint
RUN ["/usr/local/bin/keymint", "version"]
ENTRYPOINT ["/usr/local/bin/keymint"]
CMD ["serve"]
