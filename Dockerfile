# syntax=docker/dockerfile:1
ARG GAT_RUST_BUILDER=debian:bookworm-slim

FROM scratch AS sources
WORKDIR /src
COPY .bazelversion .bazel-checksums ./
COPY .shared/build-bazel-release.sh .shared/rust-toolchain.MODULE.bazel .shared/
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .bazelrc BUILD.bazel MODULE.bazel MODULE.bazel.lock ./
COPY .release-please-manifest.json .bazel-release build.rs ./
COPY src ./src

FROM ${GAT_RUST_BUILDER} AS ci-rust-inputs-prebuilt
WORKDIR /src
COPY --from=sources /src/ ./

FROM debian:bookworm-slim AS ci-rust-inputs

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates cmake curl python3 xz-utils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src

COPY .bazelversion .bazel-checksums ./
COPY .shared/install-ci-bazel.sh .shared/
RUN bash .shared/install-ci-bazel.sh /usr/local/bin/bazel
COPY --from=sources /src/ ./

FROM debian:bookworm-slim AS integration
RUN --network=none --mount=type=bind,from=gat-rust-bundle,source=/out,target=/built \
    /built/keymint serve --help > /dev/null && touch /passed

FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/jr200-labs/keymint"
LABEL org.opencontainers.image.description="keymint — GitHub App installation token broker"
LABEL org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 keymint \
    && useradd --uid 1000 --gid keymint --no-create-home --shell /usr/sbin/nologin keymint

# The build plan supplies the named artifact context.
# hadolint ignore=DL3022
COPY --from=gat-rust-bundle /out/keymint /usr/local/bin/keymint

USER keymint
RUN --mount=type=bind,from=integration,source=/passed,target=/passed test -f /passed
ENTRYPOINT ["/usr/local/bin/keymint"]
CMD ["serve"]

# The build plan supplies the runtime as a named context.
# hadolint ignore=DL3006
FROM gat-image AS smoke
RUN --network=none ["/usr/local/bin/keymint", "version"]
