#!/usr/bin/env bash
# Package an already built release binary into a reproducible archive with
# licence notices, a CycloneDX SBOM and a SHA-256 checksum file under dist/.
set -euo pipefail

version="${1:?usage: tools/package-release.sh VERSION [TARGET]}"
target="${2:-x86_64-unknown-linux-gnu}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

binary="target/$target/release/firewizz"
if [[ ! -x "$binary" ]]; then
  echo "error: $binary not found; run cargo build --release --locked --target $target" >&2
  exit 1
fi
reported="$("$binary" --version)"
if [[ "$reported" != "firewizz $version" ]]; then
  echo "error: binary reports '$reported', expected 'firewizz $version'" >&2
  exit 1
fi

# The SBOM generator is pinned so the same commit gives the same SBOM.
cyclonedx_version="0.5.10"
if [[ "$(cargo cyclonedx --version 2>/dev/null)" != "cargo-cyclonedx-cyclonedx $cyclonedx_version" ]]; then
  echo "error: cargo-cyclonedx $cyclonedx_version is required:" \
    "cargo install --locked cargo-cyclonedx --version $cyclonedx_version" >&2
  exit 1
fi

name="firewizz-$version-$target"
rm -rf dist
mkdir -p "dist/$name"
cp "$binary" LICENSE README.md "dist/$name/"
bash tools/third-party-licenses.sh "$target" >"dist/$name/THIRD-PARTY-LICENSES.txt"

# Fixed ordering, ownership, permissions and timestamps make the archive
# byte-for-byte reproducible from the same commit and binary.
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
  --mode='u+rw,go+r,go-w' -C dist -cf - "$name" | gzip -n -9 >"dist/$name.tar.gz"
rm -rf "dist/$name"

# The SBOM lists the same normal dependencies for the same target as the
# licence file; build-only and dev-only crates are not shipped. The commit time
# replaces the generation time, so the file is reproducible too.
SOURCE_DATE_EPOCH="$epoch" cargo cyclonedx --quiet --format json --spec-version 1.5 \
  --target "$target" --no-build-deps --override-filename "$name.cdx"
mv "$name.cdx.json" "dist/$name.cdx.json"
(cd dist && sha256sum "$name.tar.gz" "$name.cdx.json" >SHA256SUMS)
ls -l dist
cat dist/SHA256SUMS
