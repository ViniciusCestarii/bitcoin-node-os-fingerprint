#!/usr/bin/env bash
#
# Monthly cronjob: download the latest btcnodes.io snapshot, run the OS
# fingerprint scan, filter/classify it, and push the new scan data.
#
# Suggested crontab entry (runs at 03:00 on the 1st of every month,
# one log file per month; note the escaped % in crontab):
#   0 3 1 * * /path/to/os-fingerprinting-bitcoin-nodes/scripts/monthly_scan.sh >> /var/log/bitcoin-node-scan-$(date +\%Y-\%m).log 2>&1
#
# SECURITY: os_fingerprint.py needs root (raw-socket OS detection), so the
# scan step runs inside a Docker container instead of granting the host
# passwordless sudo. Root there is root in a throwaway container, not on
# the host. The container still needs --network host plus NET_RAW/NET_ADMIN
# capabilities to do raw-socket scanning, so it isn't fully locked down,
# but it can't touch anything else on the host filesystem or the repo's
# git credentials. Only the download and git push run on the host, with
# your normal user permissions.

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="$REPO_DIR/data"
DATE="$(date +%F)"

IMAGE_NAME="bitcoin-node-scanner"
NODES_URL="https://btcnodes.io/api/v1/snapshots/latest/"

NODES_JSON="$DATA_DIR/nodes-snapshot-${DATE}.json"
NODES_CSV="$DATA_DIR/bitcoin_nodes-${DATE}.csv"
RAW_SCAN_CSV="$DATA_DIR/raw-scan-${DATE}.csv"
FILTERED_SCAN_CSV="$DATA_DIR/scan-${DATE}.csv"
ENRICH_CSV="$DATA_DIR/enrich-${DATE}.csv"

# btcnodes.io may be offline when cron fires, so retry with backoff
# instead of failing outright.
MAX_ATTEMPTS=12
RETRY_DELAY=1800 # 30 minutes

cd "$REPO_DIR"
git checkout master
git pull --rebase

# Re-exec once so we run the version of this script we just pulled,
# not the stale copy bash already has open.
if [ -z "${MONTHLY_SCAN_REEXEC:-}" ]; then
    export MONTHLY_SCAN_REEXEC=1
    exec "$REPO_DIR/scripts/monthly_scan.sh" "$@"
fi

echo "[$DATE] Downloading node list from $NODES_URL"
attempt=1
until curl -fsSL -o "$NODES_JSON" "$NODES_URL"; do
    if [ "$attempt" -ge "$MAX_ATTEMPTS" ]; then
        echo "[$DATE] Gave up after $attempt attempts: $NODES_URL not available"
        rm -f "$NODES_JSON"
        exit 1
    fi
    echo "[$DATE] Attempt $attempt failed, retrying in ${RETRY_DELAY}s"
    attempt=$((attempt + 1))
    sleep "$RETRY_DELAY"
done

echo "[$DATE] Building scanner image"
docker build -t "$IMAGE_NAME" "$REPO_DIR"

echo "[$DATE] Converting snapshot to CSV"
docker run --rm \
    -v "$DATA_DIR:/app/data" \
    "$IMAGE_NAME" \
    scripts/snapshot_to_csv.py "/app/data/$(basename "$NODES_JSON")" "/app/data/$(basename "$NODES_CSV")"

echo "[$DATE] Running OS fingerprint scan"
docker run --rm \
    --network host \
    --cap-add NET_RAW \
    --cap-add NET_ADMIN \
    -v "$DATA_DIR:/app/data" \
    "$IMAGE_NAME" \
    os_fingerprint.py "/app/data/$(basename "$NODES_CSV")" --out "/app/data/$(basename "$RAW_SCAN_CSV")"

echo "[$DATE] Filtering scan"
docker run --rm \
    -v "$DATA_DIR:/app/data" \
    "$IMAGE_NAME" \
    scripts/filter_scan.py "/app/data/$(basename "$RAW_SCAN_CSV")" "/app/data/$(basename "$FILTERED_SCAN_CSV")"

# Freeze AS, country and user agent per node now, so the site shows the
# network as it was at scan time. Best effort: a failed download leaves the
# scan without an enrich file (backfill later with scripts/enrich_scan.py).
echo "[$DATE] Enriching scan"
DB_DIR="$(mktemp -d)"
trap 'rm -rf "$DB_DIR"' EXIT
if curl -fsSL -o "$DB_DIR/ip2asn.tsv.gz" https://iptoasn.com/data/ip2asn-combined.tsv.gz &&
    { curl -fsSL -o "$DB_DIR/dbip.csv.gz" "https://download.db-ip.com/free/dbip-country-lite-${DATE:0:7}.csv.gz" ||
      # DB-IP publishes monthly and may not have this month's file yet
      curl -fsSL -o "$DB_DIR/dbip.csv.gz" "https://download.db-ip.com/free/dbip-country-lite-$(date -d "${DATE:0:7}-01 -1 month" +%Y-%m).csv.gz"; }; then
    docker run --rm \
        -v "$DATA_DIR:/app/data" \
        -v "$DB_DIR:/app/db:ro" \
        "$IMAGE_NAME" \
        scripts/enrich_scan.py "/app/data/$(basename "$FILTERED_SCAN_CSV")" "/app/data/$(basename "$ENRICH_CSV")" \
        --ip2asn /app/db/ip2asn.tsv.gz --dbip /app/db/dbip.csv.gz \
        --snapshot "/app/data/$(basename "$NODES_JSON")" ||
        { echo "[$DATE] Enrichment failed, committing the scan without it"; rm -f "$ENRICH_CSV"; }
else
    echo "[$DATE] Could not download the AS/country databases, skipping enrichment"
fi

echo "[$DATE] Committing and pushing results"
git add "$FILTERED_SCAN_CSV"
[ -f "$ENRICH_CSV" ] && git add "$ENRICH_CSV"
git commit -m "[AUTO] add new scan scan-${DATE}.csv"
git pull --rebase
git push

echo "[$DATE] Done"
