# Generated dual-stack coverage fixtures

These captures are produced deterministically by:

```sh
python -m dualstack generate --output-dir examples/data/generated
```

No network traffic is involved: every frame is built with dpkt protocol
classes, and the same frame bytes are written into both the classic pcap and
the pcapng file of each pair. Re-running the command reproduces the files
byte-for-byte.

## Profiles

| File pair | Link layer | Frames | What it covers |
| --- | --- | --- | --- |
| `en10mb.pcap` / `en10mb.pcapng` | Ethernet (`DLT_EN10MB`) | 9 | plain IPv4/IPv6, GRE and PPPoE encapsulation, marker-only truncations, truncation inside the Ethernet header, a complete non-IP (ARP) frame |
| `linux_sll.pcap` / `linux_sll.pcapng` | Linux cooked v1 (`DLT_LINUX_SLL`) | 5 | plain IPv4/IPv6 behind an SLL header plus both truncation shapes |
| `raw.pcap` / `raw.pcapng` | raw IP (`DLT_RAW`) | 4 | frames that start at the IP header, including truncated IP headers |
| `dualstack-multi.pcapng` | one IDB per profile above | 18 | multi-interface attribution in a single pcapng section |

The expected per-interface counters are asserted by `tests/`; use
`python -m dualstack compare <file>.pcap <file>.pcapng` to re-check the
statistical parity between the two reader formats.
