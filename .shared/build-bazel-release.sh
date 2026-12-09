#!/usr/bin/env bash
# Build and export executable artifacts from a repository's release manifest.
set -euo pipefail

if (( $# != 1 )); then
    printf 'Usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi
output=${1%/}
if [[ -z "$output" || -e "$output" || -L "$output" ]]; then
    printf 'Expected a new release output directory: %s\n' "$output" >&2
    exit 2
fi

targets=()
artifacts=()
names=()
declare -A seen=()
read_manifest() {
    local manifest=$1 prefix=$2 label artifact name extra
    while read -r label artifact name extra || [[ -n "$label" ]]; do
        [[ -z "$label" || "$label" == \#* ]] && continue
        if [[ ! "$label" =~ ^//[[:alnum:]_.+/\-]*:[[:alnum:]_.+\-]+$ ||
              ! "$artifact" =~ ^[[:alnum:]_.+\-]+(/[[:alnum:]_.+\-]+)*$ ||
              "/$artifact/" == */../* ||
              ! "$name" =~ ^[[:alnum:]_][[:alnum:]_.+\-]*$ || -n "$extra" ]]; then
            printf 'Invalid release artifact declaration in %s: %s %s %s\n' "$manifest" "$label" "$artifact" "$name" >&2
            exit 2
        fi
        name="$prefix$name"
        if [[ -n "${seen[$name]:-}" ]]; then
            printf 'Duplicate release output name: %s\n' "$name" >&2
            exit 2
        fi
        seen[$name]=1
        targets+=("$label")
        artifacts+=("$artifact")
        names+=("$name")
    done < "$manifest"
}

read_manifest .bazel-release ""

if (( ${#targets[@]} == 0 )); then
    printf 'Declare at least one release artifact in .bazel-release.\n' >&2
    exit 2
fi

if [[ "${GAT_BAZEL_CI_ARTIFACTS:-}" == 1 ]]; then
    if [[ -n "${seen[ci]:-}" ]]; then
        printf 'Release output name ci conflicts with CI artifacts.\n' >&2
        exit 2
    fi
    read_manifest .bazel-ci-artifacts ci/
fi

startup_args=(--batch)
args=(--compilation_mode=opt --lockfile_mode=error)
if [[ -r /run/secrets/gat_bazel_cache_rc ]]; then
    startup_args+=(--bazelrc=/run/secrets/gat_bazel_cache_rc)
elif [[ -n "${GAT_BAZEL_DISK_CACHE:-}" ]]; then
    args+=(--disk_cache="$GAT_BAZEL_DISK_CACHE")
fi
if [[ -n "${SOURCE_REVISION:-}" ]]; then
    args+=(--define="SOURCE_REVISION=$SOURCE_REVISION")
fi
# The image verifier passes test patterns through the builder stage's ARGs.
# Test and export under the same Bazel configuration.
if [[ -n "${GAT_BAZEL_TEST_TARGETS:-}" ]]; then
    read -r -a test_targets <<< "$GAT_BAZEL_TEST_TARGETS"
    for target in "${test_targets[@]}"; do
        if [[ ! "$target" =~ ^//[A-Za-z0-9_./:+,@-]+$ ]]; then
            printf 'Invalid Bazel test target: %s\n' "$target" >&2
            exit 1
        fi
    done
    if [[ "${GAT_BAZEL_CLIPPY:-}" == 1 ]]; then
        args+=(--aspects=@rules_rust//rust:defs.bzl%rust_clippy_aspect
            --output_groups=+clippy_checks --@rules_rust//rust/settings:clippy_flag=-Dwarnings)
    fi
    bazel "${startup_args[@]}" test "${args[@]}" --nobuild_tests_only --test_output=errors -- "${targets[@]}" "${test_targets[@]}"
else
    bazel "${startup_args[@]}" build "${args[@]}" "${targets[@]}"
fi
for artifact in "${artifacts[@]}"; do
    if [[ ! -f "bazel-bin/$artifact" || ! -x "bazel-bin/$artifact" ]]; then
        printf 'Bazel did not produce the expected executable: %s\n' "$artifact" >&2
        exit 1
    fi
done

mkdir -p -- "$(dirname -- "$output")"
stage=$(mktemp -d -- "${output%/}.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
for index in "${!artifacts[@]}"; do
    install -D -m 0755 -- "bazel-bin/${artifacts[$index]}" "$stage/${names[$index]}"
done
# mktemp uses 0700. The export is read by the image's runtime user.
chmod 0755 -- "$stage"
mv -T -- "$stage" "$output"
