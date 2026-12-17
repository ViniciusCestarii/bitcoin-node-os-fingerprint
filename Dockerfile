FROM python:3.12-slim AS nmap-build

ARG NMAP_VERSION=7.993
ARG NMAP_SHA256=270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    build-essential curl bzip2 ca-certificates libpcap-dev libssl-dev patch

WORKDIR /src
RUN curl -fsSLO https://nmap.org/dist/nmap-${NMAP_VERSION}.tar.bz2 \
    && echo "${NMAP_SHA256}  nmap-${NMAP_VERSION}.tar.bz2" | sha256sum -c - \
    && tar xjf nmap-${NMAP_VERSION}.tar.bz2

# Stock nmap drops any IPv6 guess whose novelty is 15 or more. Raise it to 100
# so the top IPv6 label is reported and filtered at 70%. See CHANGELOG.md.
#
# Stock nmap also drops any IPv6 guess when another label scores within 90% of
# it. The patch ignores tied labels with novelty at or above the threshold or
# from the same OS family as the top label. See CHANGELOG.md.
#
# Stock nmap drops any IPv4 guess below 85%. The patch lowers that to 1% so the
# best guess is always reported and filtered at 85%. See CHANGELOG.md.
#
# Stock nmap also probes a random high port when it knows no closed one. The
# patch removes those probes on IPv4. See CHANGELOG.md.
WORKDIR /src/nmap-${NMAP_VERSION}
COPY nmap-patches/ /src/nmap-patches/
RUN sed -i 's/^#define FP_NOVELTY_THRESHOLD 15.0$/#define FP_NOVELTY_THRESHOLD 100.0/' FPEngine.h \
    && grep -q '^#define FP_NOVELTY_THRESHOLD 100.0$' FPEngine.h \
    && patch -p1 --forward < /src/nmap-patches/ipv6-tie-break.patch \
    && patch -p1 --forward < /src/nmap-patches/ipv4-guess-threshold.patch \
    && patch -p1 --forward < /src/nmap-patches/ipv4-no-random-port.patch \
    && ./configure --without-zenmap --without-ndiff --without-nping --without-ncat \
    && make -j"$(nproc)" \
    && make install

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends libpcap0.8

COPY --from=nmap-build /usr/local/bin/nmap /usr/local/bin/nmap
COPY --from=nmap-build /usr/local/share/nmap /usr/local/share/nmap

WORKDIR /app
COPY os_fingerprint.py .
COPY scripts/snapshot_to_csv.py scripts/snapshot_to_csv.py
COPY scripts/filter_scan.py scripts/filter_scan.py
COPY scripts/analyse_scan.py scripts/analyse_scan.py
COPY scripts/enrich_scan.py scripts/enrich_scan.py

ENTRYPOINT ["python3"]
