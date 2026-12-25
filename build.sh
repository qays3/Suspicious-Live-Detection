#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$root"

target=""
run_tests=0
for arg in "$@"; do
  case "$arg" in
    --tests) run_tests=1 ;;
    --target=*) target="${arg#--target=}" ;;
  esac
done

args=()
out="target/release"
if [ -n "$target" ]; then
  args=(--target "$target")
  out="target/$target/release"
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo was not found. Install the Rust toolchain from https://rustup.rs and run this again." >&2
  exit 1
fi

if [ "$run_tests" = "1" ]; then
  echo "running tests"
  cargo test --workspace "${args[@]}"
fi

echo "building suspicious detection"
cargo build --release -p sdetect "${args[@]}"

bin="bin/linux"
case "$target" in
  *windows*) bin="bin/win" ;;
esac
mkdir -p "$bin"

exe="$out/sdetect"
[ -f "$exe.exe" ] && exe="$exe.exe"
cp -f "$exe" "$bin/"

echo
echo "binaries:"
ls -la "$bin"
