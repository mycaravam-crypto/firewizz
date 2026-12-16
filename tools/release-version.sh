#!/usr/bin/env bash
# Validate a release tag against SemVer 2.0.0 and the crate version, then print
# the version. Used by the release workflow; safe to run locally.
set -euo pipefail

tag="${1:?usage: tools/release-version.sh vMAJOR.MINOR.PATCH[-PRERELEASE]}"
number='(0|[1-9][0-9]*)'
identifier='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
semver="^v${number}\.${number}\.${number}(-${identifier}(\.${identifier})*)?$"
if [[ ! "$tag" =~ $semver ]]; then
  echo "error: '$tag' is not vMAJOR.MINOR.PATCH[-PRERELEASE] (SemVer 2.0.0, no build metadata)" >&2
  exit 1
fi

version="${tag#v}"
crate="$(cargo metadata --no-deps --locked --format-version 1 |
  jq -r '.packages[] | select(.name == "firewizz") | .version')"
if [[ "$version" != "$crate" ]]; then
  echo "error: tag $tag does not match Cargo.toml version $crate" >&2
  exit 1
fi
printf '%s\n' "$version"
