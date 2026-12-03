#!/usr/bin/env bash
#
# Build the GitHub Pages output into _site/.
#
# Everything the page loads at runtime is produced here instead of being
# committed, so data/ stays the single source of truth.
#
#   _site/index.html        the page, with style.css and app.js
#   _site/vendor/           d3 and the country shapes for the map
#   _site/data/*.csv        copies of the committed scans, for download
#   _site/data/*.json       see scripts/build_site_data.py, plus index.json, a
#                           manifest listing the scan CSVs
#   _site/versions.html, _site/as-map.html, _site/pages/index.html
#                           redirects, keep old URLs working
#
# Run locally with: scripts/build_pages.sh && python3 -m http.server -d _site

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$REPO_DIR/_site}"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/data" "$OUT_DIR/pages"

cp "$REPO_DIR"/pages/{index.html,style.css,app.js} "$OUT_DIR/"
cp -r "$REPO_DIR/pages/vendor" "$OUT_DIR/vendor"

# Only the filtered per-scan CSVs are published; raw scans and the Bitnodes
# node lists are not committed in the first place.
shopt -s nullglob
scans=("$REPO_DIR"/data/scan-*.csv)
shopt -u nullglob

if [ ${#scans[@]} -eq 0 ]; then
    echo "build_pages: no data/scan-*.csv files found" >&2
    exit 1
fi

cp "${scans[@]}" "$OUT_DIR/data/"

# Manifest of the published scan CSVs, legacy ones included.
{
    printf '{\n  "generated": "%s",\n  "files": [\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    sep=""
    for f in "${scans[@]}"; do
        printf '%s    "%s"' "$sep" "$(basename "$f")"
        sep=$',\n'
    done
    printf '\n  ]\n}\n'
} > "$OUT_DIR/data/index.json"

# Scans without an enrich-*.csv (the legacy ones) are skipped.
python3 "$REPO_DIR/scripts/build_site_data.py" --out "$OUT_DIR/data" "${scans[@]}"

redirect() { # file target
    cat > "$OUT_DIR/$1" <<HTML
<!doctype html>
<meta charset="utf-8">
<title>Redirecting</title>
<meta http-equiv="refresh" content="0; url=$2">
<link rel="canonical" href="$2">
<p>This page moved to <a href="$2">the main page</a>.</p>
HTML
}
redirect pages/index.html "../"
redirect versions.html "./#versions"
redirect as-map.html "./#networks"

echo "build_pages: wrote $OUT_DIR with ${#scans[@]} scan file(s)"
