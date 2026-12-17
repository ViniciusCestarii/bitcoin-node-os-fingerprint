# Changelog

## IPv4 OS detection: no more random port probes (2026-12-17)

Even when scanning one port, `nmap -O` also sends TCP and UDP probes (T5-T7 and U1) to a random high port when it knows no closed one. Behind a NAT that forwards only the Bitcoin port, the router may answer them instead of the node. When nothing answers the UDP probe, nmap can count that against a match, even if a firewall just dropped it.

`nmap-patches/ipv4-no-random-port.patch` removes those probes. The pings stay, even though a router can answer them too: dropping them raised Unknowns. IPv6 is unchanged.

2,000 nodes were scanned back to back with the old and new builds, in random order. Of the 1,650 with the Bitcoin port open in both scans:

- Unknown went from 98 (5.9%) to 66 (4.0%): 34 nodes gained a class and 2 lost it.
- 35 nodes changed from one class to another, about the normal churn between two scans.
- `accuracy` rose by about 2 points on average. That doesn't mean better guesses because with fewer tests counted, the same guess can score higher.
- Other/Device rose from 32 to 46 nodes.

The change is worth it because silence on a random port says little about a node's OS, and no longer counting it gives a third fewer Unknowns. As with every guess here, the new classes can't be verified.

IPv4 `accuracy` and Unknown counts are not comparable with scans made before this change.

## IPv4 OS detection: guesses below 85% are now recorded (2026-12-03)

Stock nmap discards any IPv4 match below 85% (`OSSCAN_GUESS_THRESHOLD` in `osscan.h`), even with `--osscan-guess`, so those hosts became Unknown with no accuracy and the 70% filter never affected IPv4. `nmap-patches/ipv4-guess-threshold.patch` lowers it to 1%, so nmap reports its best guess. (0 is not used because a 0% match makes nmap abort.)

`scripts/filter_scan.py` now uses an 85% cutoff for IPv4, the same as stock nmap. The only change in the published data is that these Unknown hosts keep their `accuracy`, showing how close they were. IPv6 uses a different matcher and stays at 70%.

The IPv4 cutoff is not lower because the weaker guesses look unreliable.

I should have read the nmap code earlier instead of assuming anything about it lol. The 70% IPv4 filter was proudly filtering nothing this whole time.

## IPv6 OS detection: nmap 7.993 with two IPv6 patches (2026-12-02)

The scanner now runs nmap 7.993 built from source, with two changes to IPv6 OS detection. Before this, the Docker image installed Debian's packaged nmap, which was 7.95, not the current release. In `scan-2026-11-01.csv`, 74% of reachable IPv6 hosts (421 of 569) were Unknown versus 5.4% for IPv4 (294 of 5429).

- **Novelty threshold 15 → 100** (`FP_NOVELTY_THRESHOLD` in `FPEngine.h`). Stock nmap discards an IPv6 guess when the host looks unlike its training data, even if the guess scores 99%. See https://nmap.org/book/osdetect-guess.html#osdetect-guess-ipv6. Novelty of 100 or more (seen up to 2160) is still rejected.
- **Tie-break** (`nmap-patches/ipv6-tie-break.patch`, `classify()` in `FPEngine.cc`). Stock nmap gives no match whenever a second label scores within 90% of the top one. The patch ignores a tied label whose novelty is at or above the threshold, or whose OS family matches the top label's (e.g. two Linux kernel ranges). A tie with a plausible label from another family still gives no match.

The goal of these two patches is to make nmap treat IPv6 guesses more like IPv4 guesses.

IPv6 guesses go through the 70% accuracy filter. IPv6 results before the first scan with this build are not comparable. IPv4 results may also differ because of the nmap upgrade.

Re-probing 50 of the 421 Unknown IPv6 hosts from the scan server with this build:

- 16 no longer answered on their port (likely rotating IPv6 addresses).
- 20 scored below 70. (nmap has a much smaller IPv6 database)
- 5 that were rejected only for novelty and are now labelled, mostly "Linux 3.12 - 4.14" at novelty around 64.
- 3 had novelty of 100 or more.
- 4 were ties between different OS families. The tie-break resolved 1 of them (Windows 7 at 100%).
- 2 matched even with stock thresholds.

So the patches label roughly 6 in 50 IPv6 Unknowns.

Over all reachable IPv6 hosts, Unknown dropped from 75% (424 of 564 in `scan-2026-12-01.csv`) to 62% with this build. macOS and BSD are now detected on IPv6, the earlier scan had only Linux, Windows and Unknown.

The main limitation is nmap's much smaller IPv6 database. See [`docs/limitations.md`](docs/limitations.md).

## Darwin-based OS guesses classified as macOS (2026-12-01)

From `scan-2026-12-01.csv` on, any guess with a Darwin version (including "Apple iOS"/"tvOS") counts as macOS instead of Other/Device, since nmap can't reliably tell them apart and they are most likely Macs, not phones or TVs, running a node. Earlier scans are not re-classified.

## Node list switched to the live btcnodes.io snapshot (2026-10-01)

Scans up to and including `scan-2026-10-01.csv` took their targets from
the Bitnodes CSV (`bitnod.es/csv/bitcoin_nodes_<date>.csv`). That list
turned out to be aggregated history: nodes that went offline stayed in it,
so it kept growing every month while the set of nodes actually online did
not.

The effect shows up only as a bloated `unreachable` share. The number of
reachable hosts stayed flat while the target list doubled:

| Scan         | Targets | Reachable | Unreachable |
|--------------|--------:|----------:|------------:|
| `2026-07-08` |  16,795 |    10,645 |       36.6% |
| `2026-08-02` |  21,267 |    11,245 |       47.1% |
| `2026-09-01` |  28,857 |    11,682 |       59.5% |
| `2026-10-01` |  34,915 |    11,957 |       65.8% |

The extra targets were dead hosts that never answered, so they only add
`unreachable` rows. The results for reachable hosts (OS classes, accuracy)
are not affected and remain valid. Ignore the unreachable percentage of
these scans, or compute ratios over reachable hosts only.

`scripts/monthly_scan.sh` now uses
`https://btcnodes.io/api/v1/snapshots/latest/`, which lists only nodes
that are currently online.

**Files affected**: every `scan-*.csv` up to and including
`scan-2026-10-01.csv` (left as-is, not rescanned).

## Single-port scanning replaces the two-port method (2026-07-07)

`os_fingerprint.py` originally probed two ports per host: the actual
Bitcoin port, and port 1 as a "closed port" reference, since nmap's own
documentation recommends pairing one open and one closed port for OS
detection.

Testing that against a single-port scan of the same hosts on just one day
appart showed the opposite of what that general advice suggests: of 422 hosts
that got no OS match at all with the reference port included, 91% had a
perfectly normal `closed/reset` response on port 1, yet nmap still failed
to match them. Removing the reference port and scanning only the real port
let nmap match most of those same hosts.

The likely reason: many Bitcoin nodes sit behind a middlebox with port
forwarding configured only for the Bitcoin port. The open-port probe gets
forwarded through to the real node, but port 1 is almost never forwarded,
so that probe (and its `closed/reset` response) came from the
router/middlebox itself, not the node. nmap ended up building one
fingerprint out of TCP/IP stack behavior from two different devices, which
is internally inconsistent enough that it matches no single-OS signature.

Also new scans use nmap version 7.99 which has a more up to date os fingerprint
db.

**Files affected**: `scan-2026-07-06-legacy.csv` and
`scan-2026-07-07-legacy.csv` were scanned with the two-port method and are
left as-is (not retroactively rescanned). `scan-2026-07-08.csv` onward use
the single-port method. See the Analysis section in `README.md` for the 
actual day-over-day stability comparison.
