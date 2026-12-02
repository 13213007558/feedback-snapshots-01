# dualstack — offline IPv4/IPv6 outer-address coverage

This package answers one question for an offline pcap/pcapng capture: **for
each interface, which frames have a reliably decidable outer IP address
family, and which can only be recorded as undecidable — and why?**

It works purely from the frame bytes the dpkt readers (`dpkt.pcap.Reader`,
`dpkt.pcapng.Reader`, `dpkt.pcap.UniversalReader`) deliver. Nothing is sent on
the network.

## Verdict model

Every delivered frame is classified once, against its **outer** layer:

* `decided` — the full fixed outer IP header (20 bytes for IPv4, 40 for IPv6)
  is present, so the family and both outer source/destination addresses are
  known. Encapsulated frames (GRE, IP-in-IP, PPPoE, Ethernet-in-Ethernet,
  VLAN/MPLS) still count once against the outer family; the tunnel chain is
  recorded in `encapsulations` but never changes the denominator.
* `undecidable` — no reliable outer addresses. A stable machine-readable
  reason explains why:

| Reason | Meaning |
| --- | --- |
| `truncated_link_header` | the link-layer header itself was cut, so no outer marker is available |
| `truncated_network_header` | a link-layer marker named IPv4/IPv6, but the captured IP header is shorter than the fixed header that holds both addresses |
| `non_ip_outer` | a complete frame whose outer protocol is not IP (ARP, LLDP, unknown ethertype, ...) |
| `unknown_linktype` | the capture linktype is not supported by the analyzer |

Frames that carry only the outer marker still report their hinted family
(`marker`), so operators can see whether truncation hid an IPv4 or an IPv6
header even though the addresses are unavailable.

## Per-interface counters

Each `InterfaceReport` exposes:

* `total` — denominator: every frame delivered for the interface.
* `ipv4` / `ipv6` — decided frames per address family (`ipv4 + ipv6 == decided`).
* `decided` / `undecidable` — the two buckets (`decided + undecidable == total`).
* `reasons` — undecidable frame count per reason code.

pcap files describe a single link layer; pcapng files may contain several
Interface Description Blocks, in which case every Enhanced Packet Block is
attributed to the interface named by its `iface_id`.

## Command line

```sh
# Human-readable table (+ optional per-frame detail or JSON)
python -m dualstack report capture.pcapng --frames
python -m dualstack report capture.pcap --json

# Verify two formats use the same statistical definition
python -m dualstack compare en10mb.pcap en10mb.pcapng

# Regenerate the deterministic fixtures (and run in-memory parity checks)
python -m dualstack generate --output-dir examples/data/generated
```

## Library use

```python
from io import BytesIO
from dualstack import analyze_capture, classify_frame
from dualstack.report import format_text, compare_reports

report = analyze_capture(open('capture.pcapng', 'rb'), source='capture.pcapng')
print(format_text(report))

verdict = classify_frame(frame_bytes, linktype=1, index=0)
```

## Layout

* `dualstack/analyzer.py` — frame classification, aggregation and capture reading.
* `dualstack/captures.py` — deterministic frame builders and pcap/pcapng writers.
* `dualstack/report.py` — text/JSON rendering and cross-format parity comparison.
* `dualstack/__main__.py` — `report` / `compare` / `generate` commands.
* `tests/` — frame-level tests and end-to-end reader parity tests.
