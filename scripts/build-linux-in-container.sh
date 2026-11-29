#!/bin/sh
# WHY: record the actual musl linking environment rather than borrowing host toolchain evidence.
set -eu
expected_head=$1
evidence=$2
staging=$3
image_id=$4
kind=${5:-release}
actual_head=$(git -C "$PWD" rev-parse HEAD) || { echo 'git identity unavailable' >&2; exit 1; }
[ "$actual_head" = "$expected_head" ] || { echo 'git identity unavailable' >&2; exit 1; }
mkdir -p "$CARGO_HOME/registry"
cp -R /opt/host-registry/. "$CARGO_HOME/registry/"
# Host cache is read-only; the copied cache must be writable by the non-root builder.
chmod -R u+w "$CARGO_HOME/registry"
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=4
export CARGO_TARGET_DIR="$PWD/target/linux-musl"
export RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$HOME=/home"
triple=x86_64-unknown-linux-musl
case "$kind" in
 release) ;;
 unremapped) CARGO_TARGET_DIR="$PWD/target/decoy-$kind"; RUSTFLAGS='' ;;
 glibc-dynamic)
  CARGO_TARGET_DIR="$PWD/target/decoy-$kind"
  triple=x86_64-unknown-linux-gnu
  RUSTFLAGS="$RUSTFLAGS -C linker-features=-lld -C link-arg=-fuse-ld=bfd"
  cc -fuse-ld=bfd -Wl,--version > "$evidence/linker.txt"
  cat "$evidence/linker.txt"
  ;;
 static-openssl)
  CARGO_TARGET_DIR="$PWD/target/decoy-$kind"
  # Rust puts link-arg after its libraries; rescan the chosen musl libc after retaining crypto.
  RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,--undefined=OPENSSL_init_crypto -C link-arg=/usr/lib/libcrypto.a -C link-arg=-lc -C strip=symbols"
  ;;
 *) echo 'unknown build kind' >&2; exit 1 ;;
esac
printf '%s\n' "$RUSTFLAGS" > "$evidence/rustflags.txt"
# Escape all environment strings as JSON, including literal newlines in rustc -vV.
json() { printf '%s' "$1" | awk 'BEGIN {printf "\""} {if (NR>1) printf "\\n"; gsub(/\\/,"\\\\"); gsub(/\"/,"\\\""); gsub(/\t/,"\\t"); gsub(/\r/,"\\r"); printf "%s",$0} END {printf "\""}'; }
rustc_vv=$(rustc -vV)
sysroot=$(rustc --print sysroot)
{
 printf '{"rustc_vv":'; json "$rustc_vv"
 printf ',"sysroot":'; json "$sysroot"
 printf ',"image_id":'; json "$image_id"
 printf ',"crates":['
 separator=''
 for lib in "$sysroot/lib/rustlib/$triple/lib/"*.rlib; do
  [ -f "$lib" ] || { echo 'missing std rlibs' >&2; exit 1; }
  name=${lib##*/lib}; name=${name%-*.rlib}
  digest=$(sha256sum "$lib"); digest=${digest%% *}
  printf '%s{"name":' "$separator"; json "$name"
  printf ',"sha256":'; json "$digest"; printf '}'
  separator=,
 done
 printf ']}\n'
} > "$evidence/std-inventory-linux-x86_64.json"
{
 printf '{"rustc_vv":'; json "$rustc_vv"
 printf ',"sysroot":'; json "$sysroot"
 printf ',"image_id":'; json "$image_id"
 printf ',"CARGO_TARGET_DIR":'; json "$CARGO_TARGET_DIR"
 printf ',"builder_identity":{"repo_root":'; json "$PWD"
 printf ',"CARGO_HOME":'; json "$CARGO_HOME"
 printf ',"HOME":'; json "$HOME"
 printf ',"user":'; json "$(id -un)"
 printf '}}\n'
} > "$evidence/linux-x86_64.environment.json"
cargo clean --release --target "$triple" -p rikyu-evals-cli -p rikyu-evals-mcp
for entry in 'rikyu-evals-cli:rikyu-evals' 'rikyu-evals-mcp:rikyu-evals-sandbox'; do
 package=${entry%%:*}; binary=${entry#*:}
 cargo rustc -j 4 --release --locked --offline --target "$triple" -p "$package" --bin "$binary" -- -C "link-arg=-Wl,-Map=$staging/$triple.$binary.map"
done
