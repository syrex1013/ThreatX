#!/usr/bin/env bash
# THREATX cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   THREATX_TARGET_OS=linux             One target OS in single-target mode.
#   THREATX_TARGET_ARCH=amd64           One target arch in single-target mode.
#   THREATX_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   THREATX_BUILD_VERSION=vX.Y.Z        Version embedded in the binary and archive name.
#   THREATX_OUTPUT=/path/to/threatx       Explicit binary path in single-target mode.
#   THREATX_OUTPUT_DIR=dist             Directory for default binary paths.
#   THREATX_PACKAGE=1                   Create a zip archive for each target.
#   THREATX_PACKAGE_DIR=dist            Directory for release archives.
#   THREATX_COMPRESS=off                UPX mode: off, auto, or required.
#   THREATX_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   THREATX_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   THREATX_BUILD_NICE=10               nice(1) priority for npm/next/go steps (off = none);
#                                     keeps the desktop responsive during a build.
#   THREATX_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         Build for the current OS and architecture
  ./build.sh --target linux/amd64   Build one specific target
  ./build.sh --release               Build and package all supported targets

Options:
  --release              Build the amd64/arm64 targets for Linux, macOS, and Windows, and generate zips
  --target OS/ARCH       Set a single target, e.g. windows/amd64
  --upx                  Force UPX compression of the binary (may affect compatibility on some Linux environments)
  --no-compress          No UPX; use only Go linker trimming and zip compression
  --help                 Show this help

The multi-target list can be overridden via THREATX_TARGETS, e.g.:
  THREATX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
THREATX_RELEASE="${THREATX_RELEASE:-0}"
THREATX_COMPRESS="${THREATX_COMPRESS:-off}"
THREATX_PACKAGE="${THREATX_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      THREATX_RELEASE=1
      THREATX_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          THREATX_TARGET_OS="${target_arg%%/*}"
          THREATX_TARGET_ARCH="${target_arg##*/}"
          THREATX_TARGETS="$target_arg"
          ;;
        *) die "target must be OS/ARCH, e.g. linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      THREATX_COMPRESS=0
      shift
      ;;
    --upx)
      THREATX_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1 (use --help for usage)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go not detected (the project requires Go 1.26 or newer)"

THREATX_GOSUMDB="${THREATX_GOSUMDB:-sum.golang.org}"
if [ -z "${THREATX_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    THREATX_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    THREATX_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed with a v prefix; keep the binary version consistent.
THREATX_BUILD_VERSION="${THREATX_BUILD_VERSION#v}"
# Source revision, shown by /health and the UI next to the version. Docker builds
# pass it explicitly because the build context has no .git; a local build derives
# it from the checkout.
THREATX_REVISION="${THREATX_REVISION:-}"
if [ -z "$THREATX_REVISION" ] && command -v git >/dev/null 2>&1 \
   && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  THREATX_REVISION="$(git rev-parse HEAD 2>/dev/null || true)"
fi
THREATX_OUTPUT_DIR="${THREATX_OUTPUT_DIR:-dist}"
THREATX_PACKAGE_DIR="${THREATX_PACKAGE_DIR:-$THREATX_OUTPUT_DIR}"
THREATX_UPX_ARGS="${THREATX_UPX_ARGS:---best --lzma}"

if [ "${THREATX_RELEASE}" = "1" ]; then
  THREATX_TARGETS="${THREATX_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  THREATX_TARGET_OS="${THREATX_TARGET_OS:-$(GOSUMDB="$THREATX_GOSUMDB" go env GOOS)}"
  THREATX_TARGET_ARCH="${THREATX_TARGET_ARCH:-$(GOSUMDB="$THREATX_GOSUMDB" go env GOARCH)}"
  THREATX_TARGETS="${THREATX_TARGETS:-${THREATX_TARGET_OS}/${THREATX_TARGET_ARCH}}"
fi

# Builds saturate every core (Go linker + Next workers). nice keeps the
# desktop responsive; an idle build still gets the CPU, so wall time barely
# moves. THREATX_BUILD_NICE=off disables.
maybe_nice() {
  if [ "${THREATX_BUILD_NICE:-10}" != "off" ] && command -v nice >/dev/null 2>&1; then
    nice -n "${THREATX_BUILD_NICE:-10}" "$@"
  else
    "$@"
  fi
}

hash_cmd() {
  if command -v sha256sum >/dev/null 2>&1; then printf '%s\n' sha256sum
  elif command -v shasum >/dev/null 2>&1; then printf '%s\n' "shasum -a 256"; fi
}

# Fingerprint of everything that changes the exported frontend. A Go-only
# change must not pay a full Next build (measured ~31 s and 1.4 GB RSS for a
# cold static export here) plus an unconditional npm ci just to re-embed
# identical assets into server/webui/dist.
frontend_fingerprint() {
  local hasher="$1" dirs="web/src"
  [ -d web/public ] && dirs="$dirs web/public"
  {
    # shellcheck disable=SC2086 # $dirs is a fixed two-word list under our control
    find $dirs -type f | LC_ALL=C sort
    cat web/package.json web/bun.lock web/next.config.mjs web/postcss.config.mjs web/tsconfig.json 2>/dev/null
    # shellcheck disable=SC2086
    find $dirs -type f -print0 | LC_ALL=C sort -z | xargs -0 cat
  } | $hasher | cut -d' ' -f1
}

FRONTEND_STAMP="server/webui/.frontend-fingerprint"
if [ "${THREATX_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "THREATX_SKIP_FRONTEND=1 but server/webui/dist does not exist"
else
  # Bun installs/builds the frontend (measured here: install ~5 s at 1.1 s
  # user CPU vs npm ci ~10 s at 6.4 s user CPU). bun.lock is the install
  # lockfile for this path; package-lock.json remains only for CI's npm job.
  # Next runs under the Bun runtime via `bun --bun run` (no system Node needed).
  command -v bun >/dev/null 2>&1 || die "Bun not detected (frontend build requires Bun: https://bun.sh); install Bun or set THREATX_SKIP_FRONTEND=1 to reuse server/webui/dist."
  command -v rsync >/dev/null 2>&1 || die "rsync not detected"
  hasher="$(hash_cmd)"
  fp=""
  [ -n "$hasher" ] && fp="$(frontend_fingerprint "$hasher")"
  if [ -n "$fp" ] && [ -d server/webui/dist ] && [ -f "$FRONTEND_STAMP" ] && [ "$(cat "$FRONTEND_STAMP")" = "$fp" ]; then
    info "Frontend unchanged (${fp:0:12}), reusing server/webui/dist"
  else
    info "Building frontend static assets"
    lock_hash=""
    [ -n "$hasher" ] && lock_hash="$(cd web && $hasher bun.lock | cut -d' ' -f1)"
    # bun install reconciles all of node_modules (~719 MB here). Skip it
    # when bun.lock is unchanged since the last install.
    if [ "${THREATX_SKIP_NPM_CI:-0}" != "1" ] && { [ -z "$lock_hash" ] || [ ! -f web/node_modules/.threatx-lock-hash ] || [ "$(cat web/node_modules/.threatx-lock-hash)" != "$lock_hash" ]; }; then
      (cd web && maybe_nice bun install --frozen-lockfile)
      if [ -n "$lock_hash" ]; then
        mkdir -p web/node_modules
        printf '%s\n' "$lock_hash" > web/node_modules/.threatx-lock-hash
      fi
    fi
    (cd web && maybe_nice bun --bun run build:static)
    info "Syncing frontend assets to server/webui/dist"
    mkdir -p server/webui/dist
    rsync -a --delete web/out/ server/webui/dist/
    # The export lives in dist now. web/.next (~187 MB, mostly cache) measured
    # no gain on the next cold static export, so drop it instead of keeping a
    # second copy of the build tree on disk. Next dev rebuilds its own.
    rm -rf web/.next web/out
    if [ -n "$fp" ]; then
      printf '%s\n' "$fp" > "${FRONTEND_STAMP}.tmp"
      mv "${FRONTEND_STAMP}.tmp" "$FRONTEND_STAMP"
    fi
  fi
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$THREATX_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "THREATX_COMPRESS must be off, auto, or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$THREATX_COMPRESS" = "required" ]; then
      die "THREATX_COMPRESS=required but upx was not detected"
    fi
    warn "upx not detected; keeping the linker-compressed result: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$THREATX_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$THREATX_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format; keeping the uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression done: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="threatx-${THREATX_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${THREATX_PACKAGE_DIR}/${package_name}"
  archive="${THREATX_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "packaging requires zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # The guardian start script is the official entry point: the page's one-click
  # update relies on it to relaunch the process after it exits; running the threatx
  # binary directly means it never comes back up after an update. Ship only the one
  # matching the target OS.
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$THREATX_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "invalid target: $target (must be OS/ARCH)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "unsupported OS: $goos (supported: linux, darwin, windows)" ;;
  esac

  binary_name="threatx"
  [ "$goos" = "windows" ] && binary_name="threatx.exe"
  if [ -n "${THREATX_OUTPUT:-}" ] && [ "$THREATX_RELEASE" != "1" ]; then
    output="$THREATX_OUTPUT"
  else
    output="${THREATX_OUTPUT_DIR}/threatx-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Compiling ${goos}/${goarch}, version ${THREATX_BUILD_VERSION}${THREATX_REVISION:+ (${THREATX_REVISION:0:12})}"
  LDFLAGS="-s -w -buildid= -X main.version=${THREATX_BUILD_VERSION}"
  [ -n "${THREATX_REVISION:-}" ] && LDFLAGS="${LDFLAGS} -X main.revision=${THREATX_REVISION}"
  maybe_nice env \
    GOSUMDB="$THREATX_GOSUMDB" \
    CGO_ENABLED=0 \
    GOOS="$goos" \
    GOARCH="$goarch" \
    go build \
      -tags embedui \
      -trimpath \
      -ldflags "${LDFLAGS}" \
      -o "$output" \
      ./cmd/threatx

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$THREATX_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Build complete: $output"
}

write_checksums() {
  [ "$THREATX_PACKAGE" = "1" ] || return 0
  checksum_file="$THREATX_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$THREATX_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$THREATX_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "Neither sha256sum nor shasum detected; skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$THREATX_OUTPUT_DIR"
if [ "$THREATX_PACKAGE" = "1" ]; then mkdir -p "$THREATX_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$THREATX_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "THREATX_TARGETS must not be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$THREATX_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages generated in: $THREATX_PACKAGE_DIR"
fi
