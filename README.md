# OS Fingerprinting of Bitcoin Nodes

Scans public Bitcoin nodes with `nmap` to guess their operating system and groups the results into OS classes (Linux, BSD, Windows, macOS, Android, Solaris, etc.).

**Results:** https://viniciuscestarii.github.io/bitcoin-node-os-fingerprint

These are best-effort guesses. Read [docs/limitations.md](docs/limitations.md) before drawing conclusions.

## Data

Published scans are in [`data/`](data) as `scan-*.csv`:

| column | values |
| --- | --- |
| `ip_address` | IPv4 or IPv6 address |
| `port` | advertised Bitcoin port |
| `os_class` | `Linux`, `Android`, `BSD`, `Windows`, `macOS`, `Solaris`, `Other/Device`, `Other`, `Unknown` |
| `accuracy` | nmap confidence in its raw guess (0-100), empty if no guess |
| `host_state` | `reachable`, `unreachable`, `timeout` |

- `Unknown`: no guess, or accuracy below 85% (IPv4) or 70% (IPv6). `accuracy` is kept, so a low value explains the downgrade.
- `Other/Device`: router, firewall, printer or similar, likely a middlebox in front of the node.
- `Other`: an OS outside the tracked classes.
- `timeout`: nmap was killed before reporting. The host was never measured, so exclude it from reachability ratios.

Each scan has an `enrich-*.csv` with the same date: one row per reachable node, looked up when the scan was made so it reflects the network at that time (`scripts/enrich_scan.py`):

| column | values |
| --- | --- |
| `ip_address`, `port` | join keys into the matching `scan-*.csv` |
| `asn`, `as_name`, `as_country` | AS announcing the IP and the country it is registered in ([iptoasn.com](https://iptoasn.com)), empty if unrouted |
| `country` | where the IP is located ([IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0), empty if unknown |
| `user_agent` | node software reported by the [btcnodes.io](https://btcnodes.io) snapshot the scan used, empty if not listed |

Enrich files for scans before 2026-11-01 were backfilled on that date: AS data from that day, DB-IP from the closest month still available (2026-09 for July and August), and the btcnodes.io snapshot from the end of each scan date.

## Usage

Requires `nmap` and root.

1. Build a node list from the live
   [btcnodes.io snapshot](https://btcnodes.io/api/v1/snapshots/latest/),
   or use any CSV with `ip_address` and `port` columns:

   ```
   curl -fsSL -o nodes.json https://btcnodes.io/api/v1/snapshots/latest/
   python3 scripts/snapshot_to_csv.py nodes.json nodes.csv
   ```

2. Scan:

   ```
   sudo python3 os_fingerprint.py nodes.csv --out data/raw-scan.csv
   ```

   Flags: `--concurrency N` (default 4), `--host-timeout` (default `60s`).

3. Filter and classify:

   ```
   python3 scripts/filter_scan.py data/raw-scan.csv data/filtered-scan.csv
   ```

4. Print stats:

   ```
   python3 scripts/analyse_scan.py data/filtered-scan.csv
   ```

## Scan responsibly

`os_fingerprint.py` [sends crafted TCP, UDP and ICMP packets](https://nmap.org/book/osdetect-methods.html) to every target. Careless use looks like abusive scanning, can trip IDS alerts and get your IP blocklisted.

- Keep `--concurrency` low.
- Don't scan more often than monthly.
- Use it for aggregate statistics, not for building target lists.

## License

[MIT](LICENSE)
