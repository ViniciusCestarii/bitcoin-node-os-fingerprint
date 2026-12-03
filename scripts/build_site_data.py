"""Turn scan-*.csv + enrich-*.csv into the JSON the site loads.

Uses every scan-YYYY-MM-DD.csv that has a matching enrich-YYYY-MM-DD.csv
next to it (legacy scans never match) and writes:

  <out>/summary.json                   per-scan totals, split by IP family
  <out>/enriched/scan-YYYY-MM-DD.json  reachable nodes of one scan, with AS,
                                       country and node version
  <out>/ip/00.json .. ff.json          history of every scanned IP, for the
                                       lookup, sharded by hash of the address

Offline: all lookups were frozen into enrich-*.csv by enrich_scan.py. Used by
scripts/build_pages.sh.

    python3 scripts/build_site_data.py --out _site/data data/scan-*.csv
"""
import argparse
import csv
import json
import os
import re

# order of the chart colours in pages/app.js; keeps orange (Windows) and yellow
# (BSD) apart in stacked bars
OS = ["Linux", "Windows", "Other", "BSD", "macOS", "Android", "Unknown"]
OS_INDEX = {o: i for i, o in enumerate(OS)}
OS_INDEX["Other/Device"] = OS_INDEX["Solaris"] = OS_INDEX["Other"]
SCAN_RE = re.compile(r"scan-(\d{4}-\d{2}-\d{2})\.csv$")


def version_group(ua):
    if "Knots" in ua:
        return "Knots"
    if "FutureBit-Apollo" in ua:
        return "FutureBit Apollo"
    m = re.fullmatch(r"/Satoshi:(\d+)\.\d+[\d.]*/", ua)
    if not m:
        return "Other software"
    major = int(m[1])
    if major == 0:
        return "Core 0.x"
    if major <= 24:
        return "Core 22-24"
    return f"Core {major}"


def version_order(name):
    fixed = {"Core 0.x": (0, 0), "Core 22-24": (0, 24), "Knots": (2, 0), "FutureBit Apollo": (2, 1), "Other software": (2, 2)}
    return fixed.get(name) or (1, int(name.split()[1]))


def shard(ip):
    """FNV-1a, 32 bit, folded to 8 bits. pages/app.js has the same function."""
    h = 0x811C9DC5
    for b in ip.encode():
        h = (h ^ b) * 0x01000193 & 0xFFFFFFFF
    return f"{(h ^ h >> 8 ^ h >> 16 ^ h >> 24) & 0xFF:02x}"


def index_of(table, key):
    return table.setdefault(key, len(table))


def load(scan_path, enrich_path):
    enrich = {(r["ip_address"], r["port"]): r for r in csv.DictReader(open(enrich_path, newline=""))}
    rows = list(csv.DictReader(open(scan_path, newline="")))
    for r in rows:
        r["enrich"] = enrich[(r["ip_address"], r["port"])] if r["host_state"] == "reachable" else None
        r["os"] = OS_INDEX.get(r["os_class"], OS_INDEX["Other"])
    return rows


def summarise(name, rows):
    """Host states and, for reachable hosts, OS counts. Keyed by IP family."""
    out = {"scan": name, "date": SCAN_RE.search(name)[1]}
    for family in ("4", "6"):
        states = {"reachable": 0, "unreachable": 0, "timeout": 0}
        counts = [0] * len(OS)
        for r in rows:
            if (":" in r["ip_address"]) != (family == "6"):
                continue
            states[r["host_state"]] += 1
            if r["host_state"] == "reachable":
                counts[r["os"]] += 1
        out[family] = {"states": states, "os": counts}
    return out


def build(rows):
    """Reachable nodes as [ip, port, os, accuracy, as, country, version]; the
    last is -1 when the user agent is unknown."""
    reachable = [r for r in rows if r["enrich"]]
    names = sorted({version_group(r["enrich"]["user_agent"]) for r in reachable if r["enrich"]["user_agent"]},
                   key=version_order)
    ases, nodes = {}, []
    for r in reachable:
        e = r["enrich"]
        # one entry per ASN: a few ASNs carry different names or countries per range
        asn = int(e["asn"] or 0)
        a = ases.setdefault(asn, (len(ases), [asn, e["as_name"] or "Unknown AS", e["as_country"] or "ZZ"]))[0]
        ua = e["user_agent"]
        nodes.append([r["ip_address"], int(r["port"]), r["os"], int(r["accuracy"] or 0), a, e["country"] or "ZZ",
                      names.index(version_group(ua)) if ua else -1])
    return {"ases": [a for _, a in ases.values()], "versions": names, "nodes": nodes}


def build_shards(scans):
    """{shard: {"ases", "agents", "ips": {ip: [[scan, port, state, os_class,
    accuracy, as, country, agent]]}}}; the last three only when reachable."""
    shards = {}
    for i, rows in enumerate(scans):
        for r in rows:
            s = shards.setdefault(shard(r["ip_address"]), {"ases": {}, "agents": {}, "ips": {}})
            row = [i, int(r["port"]), r["host_state"], r["os_class"], int(r["accuracy"] or 0)]
            e = r["enrich"]
            if e:
                a = index_of(s["ases"], (int(e["asn"] or 0), e["as_name"] or "Unknown AS", e["as_country"] or "ZZ"))
                row += [a, e["country"] or "ZZ", index_of(s["agents"], e["user_agent"])]
            s["ips"].setdefault(r["ip_address"], []).append(row)
    for s in shards.values():
        s["ases"], s["agents"] = list(s["ases"]), list(s["agents"])
    return shards


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, separators=(",", ":"))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True, help="directory to write the JSON into")
    p.add_argument("scans", nargs="+")
    args = p.parse_args()
    summary, scans = [], []
    for path in sorted(args.scans):
        m = SCAN_RE.search(path)
        enrich = os.path.join(os.path.dirname(path), f"enrich-{m[1]}.csv") if m else None
        if not enrich or not os.path.exists(enrich):
            continue
        name = os.path.basename(path)[:-len(".csv")]
        rows = load(path, enrich)
        scans.append(rows)
        summary.append(summarise(os.path.basename(path), rows))
        data = build(rows)
        write_json(os.path.join(args.out, "enriched", f"{name}.json"), data)
        print(f"build_site_data: {name}: {len(data['nodes'])} reachable, {len(data['ases'])} ASes")
    shards = build_shards(scans)
    # every shard must exist, so that a missing file is an error and not "not found"
    for i in range(256):
        write_json(os.path.join(args.out, "ip", f"{i:02x}.json"),
                   shards.get(f"{i:02x}", {"ases": [], "agents": [], "ips": {}}))
    write_json(os.path.join(args.out, "summary.json"), {"os": OS, "scans": summary})
    print(f"build_site_data: {sum(len(s['ips']) for s in shards.values())} IPs in the lookup")


if __name__ == "__main__":
    main()
