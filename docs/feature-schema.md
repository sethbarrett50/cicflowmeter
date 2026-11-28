# Feature schema and reproducibility

The corrected extractor is not bit-for-bit compatible with legacy versions. Preserve the raw PCAP, exact Git revision, dependency lock, input file hash and invocation for every experiment. The legacy CAPEX pilot used commit `d11cef70f84c42f7b30556267a6e04fb26c08e20`; do not silently mix its features with corrected output.

## Scope and ordering

- Supports decoded IPv4 TCP and UDP packets. Other protocols, IPv6 and fragments lacking a decoded transport header are not supported by this flow model.
- Bidirectional identity includes source/destination IP, source/destination port and IP protocol. Forward is the first observed direction of each flow.
- Flows expire at a maximum observed age of 120 seconds or an inactivity gap of 240 seconds, including equality. Offline extraction uses packet timestamps rather than processing wall time.
- Output is in flow emission order, not necessarily start-time order. For streaming evaluation retain session identifiers and explicitly sort by the appropriate event/availability time. Start time alone is not a flow-completion timestamp.
- Directory mode enumerates paths in sorted order. Independent sessions should be processed separately, not merged as if they were one continuous capture.

## Units and definitions

| Field group | Meaning |
| --- | --- |
| timestamp | First observed packet time, UTC ISO 8601 with six fractional digits and explicit +00:00 offset. |
| protocol | IPv4 protocol number (6 TCP, 17 UDP). |
| flow_duration, IAT, active, idle | Seconds; activity periods separated by gaps greater than 5 seconds. |
| tot_fwd_pkts, tot_bwd_pkts | Counts of assigned packets by direction. |
| packet lengths and byte totals | Bytes of the Scapy packet representation, including link-layer headers when present. Keep capture encapsulation consistent. |
| header length and fwd_seg_size_min | IPv4 header lengths in bytes, not TCP segment lengths. |
| flow_byts_s, flow_pkts_s, directional packet rates | Bytes or packets per second; zero for zero-duration flows. |
| flag counts | TCP packets with the corresponding flag set; UDP does not contribute. |
| init_fwd_win_byts, init_bwd_win_byts | TCP advertised window field, not window-scale-adjusted size. |
| bulk statistics | Derived from directional payload groups; threshold four packets, gap at most one second. |
| subflow fields | Legacy aliases of whole-flow directional totals, not independently measured subflow averages. |
| standard deviation and variance | Population statistics; variance has squared units. Empty samples return zero; singleton samples retain their observed value with zero variance. |

This document describes current implementation semantics rather than asserting exact equivalence to the Java CICFlowMeter. Remaining feature definitions require independent acceptance tests. Store original and corrected outputs separately.

## Offline packet accounting

On final flush the extractor reports counts of packets seen, accepted TCP and UDP packets, excluded non-IPv4 packets, excluded IPv4 protocols, missing transport headers and emitted packets. For successful offline CSV extraction, seen equals accepted plus excluded, and emitted equals accepted. Live counts cover only packets delivered by the capture filter; they are not interface-wide counts.

ICMP errors may quote a UDP header, but are not themselves UDP packets. A broad Wireshark display filter such as `ip && udp` can match these quoted headers. For the historical pilot, 300 such frames accounted for the entire difference between the broad filter and eligible UDP counts (15,959 vs 15,659). TCP counts were 5,443, and all 21,102 eligible packets were conserved. Three independent extractions at revision `8a25a40eba81f629b38c16d491e3c1a33c72314a` produced identical CSV SHA256 hashes. This validates packet conservation for that capture, not all feature definitions or capture formats.
