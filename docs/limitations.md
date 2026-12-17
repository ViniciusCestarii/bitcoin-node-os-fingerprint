# Limitations

## OS detection is a guess

nmap matches a host's TCP/IP stack behavior against a signature database and
returns the closest match with a confidence score. It is not a fact.

- **Unknown is expected.** It means nmap found no match it was confident in.
- **Low-confidence guesses are dropped.** Anything under 85% accuracy on IPv4, or
  70% on IPv6, becomes `Unknown`. The cutoffs differ because the scores do: on
  IPv4 it is the share of fingerprint tests that matched (85% is nmap's own
  cutoff), on IPv6 it is a classifier score with no cutoff in nmap. 70% is our
  choice, and the exact value matters little because IPv6 scores are almost
  always either very high or very low.
- **Middleboxes may distort fingerprints.** A router, firewall or NAT in front
  of the node may answer or alter some probes, mixing its fingerprint with the
  real machine's. This can lower accuracy and push more hosts into `Unknown`.
- **Shared kernels blur classes.** Android shares Linux's kernel, macOS/iOS
  share XNU, so nmap can confuse them.

## IPv6 has far more Unknowns

nmap's IPv6 database is much smaller than its IPv4 one and has almost no
modern Linux, so IPv6 hosts end up `Unknown` far more often. Fingerprints in
nmap 7.993, counted by OS class (one fingerprint can count toward several
kernel versions):

| | IPv4 ([`nmap-os-db`](https://github.com/nmap/nmap/blob/v7.992/nmap-os-db)) | IPv6 (model in [`FPModel.cc`](https://github.com/nmap/nmap/blob/v7.992/FPModel.cc)) |
| --- | --- | --- |
| All | 6,108 | 398 (in 101 labels) |
| Linux | 1,468 | 173 |
| Linux 4.x | 129 | 41 |
| Linux 5.x | 65 | 8 |
| Linux 6.x | 25 | 2 |

Both databases are built from fingerprints submitted by nmap users. If you
run a machine whose OS you know for certain, you can help by scanning it
(add `-6` for IPv6) and submitting the fingerprint at
https://nmap.org/submit/.

## Results for one host are noisy

The same host can get a different classification on another run. One host
returned `Synology DiskStation Manager 5.2-5644` on one scan and
`Linux 3.4 - 3.10` on another, same IP, same port, same 97% accuracy. DSM is
Linux-based, so small noise flips which signature wins, and with it the
`os_class` (`Other/Device` vs `Linux`).

Across the two legacy scans, 256 of 10,302 hosts reachable on both days
(~2.5%) flipped `os_class`, mostly `Linux ↔ Unknown` and
`Linux ↔ Other/Device`.

Treat per-class proportions as the signal, not any single row.

## Aggregates are stable

`scan-2026-07-08.csv` and `scan-2026-07-09.csv` are single-port runs against
independently fetched Bitnodes exports one day apart:

| | 2026-07-08 | 2026-07-09 |
| --- | --- | --- |
| Reachable | 63.4% | 62.8% |
| Linux | 70.9% | 71.0% |
| Unknown | 18.6% | 18.3% |
| Windows | 4.5% | 4.7% |

Every class is within about half a point. This is also why scanning daily is
pointless: it barely changes the numbers but keeps sending unsolicited probes
to every node operator. Monthly is enough.

## Coverage

- **Many nodes are unreachable.** Hosts that are down or refuse inbound
  connections (e.g. outbound-only nodes) show up as `unreachable` with no guess.
- **Only IPv4 and IPv6.** Other Bitcoin address types (Tor, I2P, CJDNS) don't
  map to the real machine running the node.
- **Not every probe goes to the Bitcoin port.** Most do, but nmap also pings the
  host, and on IPv6 sends a UDP probe to a random high port. A router or
  firewall may answer those instead of the node.
- **Older scans sent more probes.** IPv4 scans up to `scan-2026-12-01.csv` also
  probed a random high port. The first two (`scan-2026-07-06-legacy.csv`,
  `scan-2026-07-07-legacy.csv`) probed port 1 too, which suppressed correct
  matches. They are kept as-is (see [`CHANGELOG.md`](../CHANGELOG.md)).

## No OS versions are published

The dataset only keeps the general OS class. Version guesses are even less
accurate, and publishing them would hand out a list of hosts running known
vulnerable software.
