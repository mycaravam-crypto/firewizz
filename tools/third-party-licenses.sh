#!/usr/bin/env bash
# Print the licence files of every crate reachable from firewizz through
# normal (non-dev, non-build) dependencies for TARGET. Conservative: crates
# used only by the library or as proc-macros are included as well.
set -euo pipefail

target="${1:-x86_64-unknown-linux-gnu}"
metadata="$(cargo metadata --locked --format-version 1 --filter-platform "$target")"
packages="$(jq -r '
  def closure($graph):
    {seen: [], todo: [.]}
    | until(.todo == [];
        .todo[0] as $id
        | .todo |= .[1:]
        | if any(.seen[]; . == $id) then .
          else .seen += [$id] | .todo += ($graph[$id] // [])
          end)
    | .seen;
  . as $m
  | ($m.resolve.nodes
     | map({key: .id,
            value: [.deps[] | select(any(.dep_kinds[]; .kind == null)) | .pkg]})
     | from_entries) as $graph
  | ($m.resolve.root | closure($graph)) as $ids
  | [$m.packages[]
     | select(.id != $m.resolve.root)
     | select(.id as $id | any($ids[]; . == $id))]
  | sort_by(.name, .version)[]
  | [.name, .version, (.license // "UNKNOWN"), (.manifest_path | rtrimstr("/Cargo.toml"))]
  | @tsv' <<<"$metadata")"

echo "Third-party software included in or used to build firewizz ($target)."
echo "Each section lists the crate, its declared licence and its shipped licence files."
while IFS=$'\t' read -r name version license dir; do
  [[ -n "$name" ]] || continue
  printf '\n================================================================\n'
  printf '%s %s\nLicense: %s\n' "$name" "$version" "$license"
  printf '================================================================\n'
  mapfile -t files < <(find "$dir" -maxdepth 1 -type f \
    \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' -o -iname 'UNLICENSE*' \) |
    LC_ALL=C sort)
  if ((${#files[@]} == 0)); then
    echo "warning: $name $version ships no licence file" >&2
    echo "(No licence file is shipped in the crate package; see its declared licence.)"
  fi
  for file in "${files[@]}"; do
    printf -- '\n--- %s ---\n\n' "$(basename "$file")"
    cat "$file"
  done
done <<<"$packages"
