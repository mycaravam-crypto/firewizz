#!/usr/bin/env bash
# Development-only experiment; never installed or invoked by Firewizz.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
target=x86_64-unknown-linux-gnu
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
# Use the repository toolchain explicitly outside the checkout.
export RUSTUP_TOOLCHAIN="$toolchain"
cargo build --release --locked --target "$target"
baseline="$(stat -c %s "target/$target/release/firewizz")"
printf 'Baseline: %s bytes (%s)\n' "$baseline" "$target"
for candidate in typed raw; do
  dir="$work/$candidate"
  mkdir -p "$dir/src"
  cat > "$dir/Cargo.toml" <<'TOML'
[package]
name = "policy-spike"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
serde_json = "1"
serde-saphyr = "=3.1.0"
jsonschema = { version = "=0.58.6", default-features = false }

[profile.release]
lto = true
codegen-units = 1
strip = true
TOML
  if [[ "$candidate" == typed ]]; then
    sed -i '/^\[dependencies\]/a openapiv3 = "=2.2.0"' "$dir/Cargo.toml"
  fi
  cp tools/policy-spike.rs "$dir/src/main.rs"
  if [[ "$candidate" == typed ]]; then
    sed -i '/^    let document: Value =/i\    let _: openapiv3::OpenAPI = serde_saphyr::from_str(SPEC).expect("typed OpenAPI");\n    assert!(serde_saphyr::from_str::<openapiv3::OpenAPI>(UNKNOWN_FIELD_SPEC).is_ok(), "typed model drops unknown fields");' "$dir/src/main.rs"
  fi
  (
    cd "$dir"
    cargo generate-lockfile
    cargo tree --locked --target "$target" --prefix none --format '{p} {l}' > tree.txt
    cargo build --release --locked --target "$target"
    "target/$target/release/policy-spike"
    bytes="$(stat -c %s "target/$target/release/policy-spike")"
    printf '\nCandidate: %s\nUnique dependency entries: %s\nBinary: %s bytes\nDelta from M1: %+d bytes\n' \
      "$candidate" "$(sort -u tree.txt | wc -l)" "$bytes" "$((bytes-baseline))"
    cat tree.txt
    printf '\nResolved lockfile (%s):\n' "$candidate"
    cat Cargo.lock
  )
done

# Parse-only reference: YAML and JSON handling without schema validation,
# to separate parser cost from validator cost.
dir="$work/parse-only"
mkdir -p "$dir/src"
cat > "$dir/Cargo.toml" <<'TOML'
[package]
name = "policy-spike"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
serde_json = "1"
serde-saphyr = "=3.1.0"

[profile.release]
lto = true
codegen-units = 1
strip = true
TOML
cat > "$dir/src/main.rs" <<'RS'
fn main() {
    let value: serde_json::Value = serde_saphyr::from_str("a: [1, two]\n").expect("YAML");
    assert_eq!(value["a"][1], "two");
    println!("Parse-only assertions passed.");
}
RS
(
  cd "$dir"
  cargo generate-lockfile
  cargo tree --locked --target "$target" --prefix none --format '{p} {l}' > tree.txt
  cargo build --release --locked --target "$target"
  "target/$target/release/policy-spike"
  bytes="$(stat -c %s "target/$target/release/policy-spike")"
  printf '\nCandidate: parse-only\nUnique dependency entries: %s\nBinary: %s bytes\nDelta from M1: %+d bytes\n' \
    "$(sort -u tree.txt | wc -l)" "$bytes" "$((bytes-baseline))"
)
