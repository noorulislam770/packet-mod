# packet-mod

Generate tunnelled and tagged test traffic for network devices: packet brokers, DPI engines, firewalls, load balancers and NIC offloads.

[`packet-mod.py`](packet-mod.py) is a single script with several modes. All modes use the same header-building code, so a VXLAN, GRE or GTP-U header has the same format whichever mode you use. Layers can be stacked (`vlan+vxlan`, `qinq+gre`, …), see [Layer stacks](#layer-stacks).

| Mode | Command | What it does | Output |
|------|---------|--------------|--------|
| **pcap mode** | `packet-mod.py <file.pcap> <protocol> [fragmented[=N%]]` | Reads an existing capture and wraps **every packet** in a tunnel or tag. It can also fragment the packets. | A new `.pcap` file |
| **replay mode** | `packet-mod.py <iface> <protocol> <speed> [options]` | Builds random traffic of the chosen tunnel or tag and sends it out of a network interface at a fixed rate (for example `4G`). | Live traffic on the wire |
| **Napatech mode** | `packet-mod.py napatech <file.pcap or protocol> <port> ...` | Replays a pcap, or generates live traffic, on a Napatech SmartNIC port. | Live traffic on the wire |
| **serve mode** | `packet-mod.py serve` | HTTP API and web UI: run the generator and change layers, rate and fragmentation while it runs, or replay an uploaded or server-side pcap. | Live traffic, controlled from a browser or scripts |

To replay a `.pcap` produced by pcap mode at a chosen speed, use [tcpreplay](https://tcpreplay.appneta.com/); see [Replaying pcaps at different speeds](#replaying-pcaps-at-different-speeds).

---

## Contents

- [Supported encapsulations](#supported-encapsulations)
- [Requirements](#requirements)
- [Installation](#installation)
- [Pcap mode: encapsulate a capture](#pcap-mode-encapsulate-a-capture)
- [Replaying pcaps at different speeds](#replaying-pcaps-at-different-speeds)
- [Replay mode: live traffic at a fixed rate](#replay-mode-live-traffic-at-a-fixed-rate)
- [Napatech mode: replay a pcap on a Napatech SmartNIC](#napatech-mode-replay-a-pcap-on-a-napatech-smartnic)
- [Napatech mode: live traffic without a pcap](#napatech-mode-live-traffic-without-a-pcap)
- [Layer stacks](#layer-stacks)
- [Serve mode: API and web UI](#serve-mode-api-and-web-ui)
- [Configuration (.env)](#configuration-env)
- [How it works](#how-it-works)
- [Verifying the output](#verifying-the-output)
- [Limitations](#limitations)
- [Contributing](#contributing)
- [License](#license)

---

## Supported encapsulations

The same protocol names work in both modes.

| Name | Standard | Resulting frame |
|------|----------|-----------------|
| `vlan` | IEEE 802.1Q | Eth / 802.1Q / payload |
| `qinq` (`dot1ad`) | IEEE 802.1ad | Eth / S-tag (0x88A8) / C-tag (0x8100) / payload. See [QinQ](#qinq). |
| `vntag` | Cisco VN-Tag (0x8926) | Eth / VN-Tag / payload |
| `fabricpath` | Cisco FabricPath (0x8903) | FabricPath outer header / original Eth frame |
| `trill` | RFC 6325 (0x22F3) | Outer Eth / TRILL / Eth + 802.1Q / payload |
| `ppp` (`pppoe`) | RFC 2516 / RFC 1661 | Eth / PPPoE session / PPP / IP |
| `gre` | RFC 2784 / RFC 2890 | Eth / IPv4 / GRE (Key + Sequence) / IP |
| `nvgre` | RFC 7637 | Eth / IPv4 / GRE (0x6558) / Eth / … |
| `vxlan` | RFC 7348 | Eth / IPv4 / UDP 4789 / VXLAN / Eth / … |
| `geneve` | RFC 8926 | Eth / IPv4 / UDP 6081 / GENEVE (one option) / Eth / … |
| `l2tp` | RFC 2661 (L2TPv2) | Eth / IPv4 / UDP 1701 / L2TP / PPP / IP |
| `lisp` | RFC 9300 | Eth / IPv4 / UDP 4341 / LISP / IP |
| `gtp` (`gtpu`) | 3GPP TS 29.281 (GTPv1-U) | Eth / IPv4 / UDP 2152 / GTP-U / IP |
| `none` | — | No extra layer. In pcap mode, combine it with `fragmented` to fragment only; in replay mode it sends plain IPv4 traffic. |

Names are case-insensitive, and `-` / `_` are ignored, so `VN-Tag`, `fabric_path` and `GTP-U` all work.

**IP tunnels** (`gre`, `nvgre`, `vxlan`, `geneve`, `l2tp`, `lisp`, `gtp`) add an outer Ethernet + IPv4 header. **L2 tags** (`vlan`, `qinq`, `vntag`, `fabricpath`, `trill`, `ppp`, `none`) do not. This difference matters for fragmentation.

---

## Requirements

- **Linux.** Replay mode uses `AF_PACKET` raw sockets and `fork`.
- **Python 3.9 or newer.**
- **[Scapy](https://scapy.net/)**, tested with 2.7.0. Both modes need it.
- **root or `CAP_NET_RAW`** for replay mode and for `tcpreplay`.
- Optional, for Napatech mode: the Napatech 3GD software (driver + `ntservice` running, `ntpcap_replay` and `libntapi.so` under `/opt/napatech3`, or set `NAPATECH3_PATH`).
- Optional: `tcpreplay` to replay pcaps, and `tshark`, Wireshark or `tcpdump` to inspect the output.

## Installation

```bash
git clone https://github.com/noorulislam770/packet-mod.git
cd packet-mod

python3 -m venv venv
. venv/bin/activate
pip install scapy

# optional tools (Debian/Ubuntu)
sudo apt install tcpreplay tshark tcpdump
```

Replay mode needs root. If you installed Scapy in a venv, call the venv's Python under `sudo`:

```bash
sudo venv/bin/python packet-mod.py ens1 vxlan 1G
```

### How the mode is chosen

The script looks at its arguments:

- **Serve mode** if the first argument is `serve` and no file of that name exists.
- **Napatech mode** if the first argument is `napatech` (or `nt`) and no file of that name exists. The second argument is either a pcap file (replay it) or a protocol (generate traffic).
- **Replay mode** if there are at least three arguments, the first one is **not an existing file**, and the third one is not `fragmented` / `fragment` / `frag`. The first argument must then be a network interface listed in `/sys/class/net`.
- **Pcap mode** otherwise.

---

## Pcap mode: encapsulate a capture

```text
python3 packet-mod.py <file.pcap> <PROTOCOL> [fragmented[=N%]]
```

| Argument | Description |
|----------|-------------|
| `file.pcap` | Input capture (pcap or pcapng). Must be an **Ethernet** capture (link type 1). |
| `PROTOCOL` | One of the names in [Supported encapsulations](#supported-encapsulations). |
| `fragmented` | Optional. Also accepts `fragment` or `frag`. Turns on IPv4 fragmentation, described below. `fragmented=N` sets the share of fragmented packets to N % (default 40 %). |

### Examples

```bash
# Wrap every packet in VXLAN
python3 packet-mod.py capture.pcap vxlan
# -> wrote 1200 packets to capture-out-vxlan.pcap

# Add an 802.1Q tag to every packet
python3 packet-mod.py capture.pcap vlan

# Make every packet QinQ (S-tag + C-tag; already-tagged packets get just the S-tag)
python3 packet-mod.py capture.pcap qinq

# GTP-U with ~40 % of the packets split into two outer-IP fragments
python3 packet-mod.py capture.pcap gtp fragmented
# -> capture-out-gtp-fragmented.pcap

# GRE with 5 % of the packets fragmented, like a typical network
python3 packet-mod.py capture.pcap gre fragmented=5
# -> capture-out-gre-fragmented5.pcap, "fragmented 258 of 5000 input packets (5.16%, target 5%)"

# Fragment only, with no extra layer (also converts pcapng to pcap)
python3 packet-mod.py capture.pcapng none fragmented
```

### Output files

The output is written **next to the input file** as `<name>-out-<protocol>[-fragmented].pcap`. Existing files are never overwritten. If the name is taken, a counter is added: `capture-out-vxlan-1.pcap`, `capture-out-vxlan-2.pcap`, …

The output is a classic little-endian pcap with microsecond timestamps and Ethernet link type. The original packet timestamps are kept, so a replay at "original speed" reproduces the original timing.

### What gets generated

- **One coherent tunnel per run.** All random values (outer MACs and IPs, VLAN ID and PCP, QinQ S-VID and C-VID, VNI, VSID, TEID, GRE key, PPPoE session ID, TRILL nicknames, …) are chosen **once per run**. The whole output therefore looks like a single tunnel or tag set. Run the tool again to get different values.
- **Outer addressing** for IP tunnels uses random locally administered MACs and `10.x.x.x` IPs. DF is set unless `fragmented` is used.
- **Per-flow entropy.** VXLAN, GENEVE and LISP derive the UDP source port (49152–65535) from a hash of the inner MAC pair, as real VTEPs do. NVGRE uses the same hash for the 8-bit FlowID.
- **GRE** always sets the Key and Sequence Number bits. The sequence number increases by one for every packet.
- **GENEVE** carries one 8-byte option (experimental class `0xFFFF`) with random data.
- **NVGRE and VXLAN** remove any 802.1Q or QinQ tags from the inner frame (RFC 7637 §3.3, RFC 7348 §6.1).
- **TRILL** adds an 802.1Q tag to the inner frame. An inner multicast destination produces a multi-destination (M=1) frame to `01:80:c2:00:00:40`.
- **Pass-through rules:**
  - `l2tp`, `ppp`, `lisp`, `gre` and `gtp` carry IP only. Non-IP frames (ARP, LLDP, …) are copied unchanged.
  - A packet that already carries the requested layer is copied unchanged (for example, VXLAN traffic in `vxlan` mode).
  - Frames shorter than 14 bytes are copied unchanged.

### QinQ

`qinq` behaves like an IEEE 802.1ad provider edge port. The result is always a QinQ frame with an S-tag (TPID `0x88A8`) followed by a C-tag (TPID `0x8100`):

| Input frame | Result |
|-------------|--------|
| Untagged | An S-tag and a C-tag are added, both with random VID and PCP (DEI = 0). |
| 802.1Q tagged (`0x8100`) | Only the S-tag is pushed on top. The existing tag becomes the C-tag and keeps its VID and PCP. |
| Already S-tagged (`0x88A8` or legacy `0x9100`) | Copied unchanged. |

Untagged and tagged packets in the same capture get the same S-VID, so the whole file looks like one service VLAN. Some vendors use `0x9100` or `0x8100` as the S-tag TPID; change `QINQ_S_TPID` at the top of the script to generate those instead.

Every pcap-mode output is itself a valid input, so you can stack layers by running the tool more than once. For example, QinQ frames carried inside GENEVE:

```bash
python3 packet-mod.py capture.pcap qinq              # -> capture-out-qinq.pcap
python3 packet-mod.py capture-out-qinq.pcap geneve   # -> Eth / IPv4 / UDP / GENEVE / Eth / S-tag / C-tag / IP
```

NVGRE and VXLAN remove the tags from the inner frame (see above), so they cannot carry QinQ.

### Fragmented mode

With `fragmented`, about **40 %** of packets (`FRAGMENT_PROBABILITY`) are split into **two IPv4 fragments**. With `fragmented=N` it is N % instead: `fragmented=5`, `fragmented=2%` and `fragmented=0.5` all work, and the value is always a percentage. The script prints the share it actually got. IPv6, non-IP and already-fragmented packets are never split, so the actual share can be lower than N. The split point is a random multiple of 8 bytes. The first fragment carries at least 32 bytes of payload, so the full L4 and tunnel header stays in fragment 1.

| Protocol type | What is fragmented |
|---------------|--------------------|
| IP tunnels | The **outer** IPv4 packet. Fragment 1 = outer IP + UDP/GRE + tunnel header + start of the inner packet. Fragment 2 = outer IP + the rest of the payload. |
| L2 tags | The packet's **own** IPv4 header. The tag is then added to each fragment. |

DF is cleared on fragmented packets. Both fragments have the same IP ID and a correct header checksum. Fragment 2 is timestamped 1 µs after fragment 1.

These packets are skipped (left whole): IPv6, packets with IP options, packets that are already fragments, truncated captures, and payloads too small to split.

Edit the constants near the top of the script to change the behaviour:

```python
FRAGMENT_PROBABILITY = 0.4   # share of packets that get fragmented
MIN_FIRST_FRAGMENT   = 32    # minimum payload bytes in fragment 1
```

---

## Replaying pcaps at different speeds

Any pcap from pcap mode can be sent out of an interface with `tcpreplay`. Common speed options:

```bash
IF=eth1
PCAP=capture-out-vxlan.pcap

# Original timing (uses the pcap timestamps)
sudo tcpreplay -i $IF $PCAP

# 10x faster / half speed than the original timing
sudo tcpreplay -i $IF --multiplier=10 $PCAP
sudo tcpreplay -i $IF --multiplier=0.5 $PCAP

# Fixed bit rate in Mbit/s (here 4 Gbit/s)
sudo tcpreplay -i $IF --mbps=4000 $PCAP

# Fixed packet rate
sudo tcpreplay -i $IF --pps=100000 $PCAP

# As fast as the NIC allows
sudo tcpreplay -i $IF --topspeed $PCAP

# Loop forever at 1 Gbit/s, pcap preloaded into RAM (recommended for high rates)
sudo tcpreplay -i $IF --mbps=1000 --loop=0 --preload-pcap $PCAP
```

`tcpreplay` prints the achieved rate, packet count and failed sends at the end of each run. See `man tcpreplay` for more options, such as `--limit`, `--duration` and `--stats`.

> Because pcap mode fixes the tunnel values once per run, looping one file replays the same tunnel. For more variety, generate several files (run the script a few times) and pass them all to `tcpreplay`, or use replay mode.

For hardware-paced replay on a Napatech SmartNIC, see [Napatech mode](#napatech-mode-replay-a-pcap-on-a-napatech-smartnic).

---

## Replay mode: live traffic at a fixed rate

Replay mode does **not** read a pcap. It builds random, valid packets of the chosen tunnel or tag in memory and sends them out of an interface at a target rate, until a duration expires or you press Ctrl-C. Use it to load-test a device at a fixed speed with a constantly changing mix of tunnel values and flows.

```text
sudo python3 packet-mod.py <iface> <PROTOCOL> <speed> [fragment[=N%]] [wire] [duration=S] [mtu=N] [workers=N]
                           [mirror=TARGET ...]
```

| Argument | Description |
|----------|-------------|
| `iface` | Interface to send on, e.g. `ens1f0`. |
| `PROTOCOL` | Any name from [Supported encapsulations](#supported-encapsulations). `none` sends plain IPv4. |
| `speed` | Bits per second with an optional decimal `K`/`M`/`G` suffix: `800M`, `2.5G`, `4G` (= 4,000,000,000 bit/s). A trailing `b`/`bps` is accepted. |
| `fragment` | Also accepts `fragmented` or `frag`. Every datagram is larger than the MTU and is sent as a group of **2–4 IPv4 fragments** that reassemble into one valid packet. See [Fragmentation in replay mode](#fragmentation-in-replay-mode). With `fragment=N` (`fragment=5`, `fragment=2%`, `fragment=0.5`), only **N % of the datagrams** are fragmented, picked at random; the rest are whole packets up to the MTU. |
| `wire` | Count Ethernet wire overhead (FCS 4 + preamble 8 + IFG 12 = 24 B per frame) toward the rate. By default only L2 frame bytes are counted, which matches `tcpreplay --mbps`. |
| `duration=S` | Stop after `S` seconds. Default: run until Ctrl-C. |
| `mtu=N` | IP MTU used for packet sizing and fragmentation, 576–16000. Default: 1500. For `ppp`, the 8 bytes of PPPoE + PPP come out of this MTU. |
| `workers=N` | Number of sender processes. Default: chosen from the speed, about one per 720 Mbit/s, capped at the CPU count. |
| `mirror=TARGET` | Also send every frame to `TARGET`: another interface, or `nt:PORT` for a Napatech port. Repeat for more targets. See [Mirroring to a second target](#mirroring-to-a-second-target). |

### Examples

```bash
# 4 Gbit/s of GRE until Ctrl-C
sudo python3 packet-mod.py ens1 gre 4G

# 4 Gbit/s of fragmented GRE
sudo python3 packet-mod.py ens1 gre 4G fragment

# 800 Mbit/s of fragmented VXLAN for 60 s
sudo python3 packet-mod.py ens1 vxlan 800M fragment duration=60

# 10 Gbit/s at wire rate with jumbo frames and 8 workers
sudo python3 packet-mod.py ens1 geneve 10G wire mtu=9000 workers=8

# 1 Gbit/s of GRE with 5 % of the datagrams fragmented
sudo python3 packet-mod.py ens1 gre 1G fragment=5

# Same traffic on ens1 and, frame for frame, on Napatech port 0
sudo python3 packet-mod.py ens1 gre 1G fragment=5 mirror=nt:0

# Plain IPv4 traffic with fragmentation, no tunnel
sudo python3 packet-mod.py ens1 none 1G fragment

# 2 Gbit/s of QinQ (S-tag + C-tag, random VIDs per datagram) for 30 s
sudo python3 packet-mod.py ens1 qinq 2G duration=30
```

### Sample output

Illustrative; actual numbers depend on your CPU and NIC.

```text
ens1: gre + outer-IP fragmentation at 4.000 Gbit/s (frame bytes), mtu 1500, 6 worker(s) on 16 cpu(s). Ctrl-C to stop.
[   2s]  3.998 Gbit/s    341,220 frames/s   126,375 groups/s  (total 126,375 groups)
[   3s]  4.001 Gbit/s    341,503 frames/s   126,480 groups/s  (total 252,855 groups)
...
done: 3,413,002 frames, 1,264,075 groups, 5.002 GB in 10.0s = 4.001 Gbit/s (target 4.000)
```

- A *group* is one datagram: either a single frame, or all the fragments of one datagram in `fragment` mode.
- Each worker spends **1–2 seconds** building its packet pool before it starts sending, so the first rate line appears after a short delay.
- If the achieved rate falls below 97 % of the target, the tool prints a warning. In that case, add CPUs or `workers=N`, or lower the speed.
- It also warns if the requested speed exceeds the link speed reported in `/sys/class/net/<iface>/speed`.

### What gets generated

- **Header format is identical to pcap mode.** Replay mode calls the same `add_<protocol>` functions, so a GRE header always has Key + Sequence, GENEVE has one option, TRILL has an inner 802.1Q tag, and so on.
- **Tunnel values vary between datagrams.** Each pre-built datagram gets its own random context: VNI, VSID/FlowID, TEID, GRE key, L2TP tunnel/session IDs, LISP instance ID, VLAN ID/PCP, QinQ S-VID/C-VID, VN-Tag VIFs, FabricPath addresses, TRILL nicknames, PPPoE session ID, … In pcap mode, by contrast, one set of values covers the whole file. Because every datagram has its own context, the GRE sequence number is a random value per datagram here, not a counter.
- **Outer Ethernet:** source MAC is the interface's own MAC. Destination MAC is `02:00:00:00:00:02`.
- **Outer IPv4:** source in `10.0.0.0/8`, destination in `172.16.0.0/24`, TTL 64, DF set unless fragmenting. Every group gets a **unique `(src IP, dst IP, IP ID)` tuple** for up to 2⁴⁸ groups, so fragments from different datagrams can never be reassembled together. This holds across all workers.
- **Inner traffic (IP tunnels):** a random Ethernet frame with about 90 % IPv4 and 10 % IPv6. IPv4 carries UDP, TCP or ICMP, and IPv6 carries UDP or TCP. Inner addresses are random from `10/8` and `2001:db8::/32`.
- **Inner traffic (L2 tags and `none`):** IPv4 carrying UDP, TCP or ICMP.
- **Checksums are valid:** IPv4 header, inner UDP/TCP/ICMP, and the outer UDP checksum of `l2tp`, `lisp`, `geneve` and `gtp`. They are corrected for each group's addresses (see [How it works](#how-it-works)). VXLAN sends an outer UDP checksum of 0, as RFC 7348 recommends.
- **Sizes:** without `fragment`, about 40 % small packets (64–300 B IP) and the rest up to the MTU. With `fragment`, the datagram's IP length is between about the MTU and 3× the MTU. Frames are padded to 60 bytes.

### Fragmentation in replay mode

| Protocol type | What is fragmented |
|---------------|--------------------|
| IP tunnels | The **outer** IPv4 packet. Fragment 1 = outer IP + UDP/GRE + tunnel header + start of the inner packet. Later fragments = outer IP + the rest of the payload. The inner packet is not touched. |
| L2 tags and `none` | The packet's **own** IPv4 packet. The tag or header is added to every fragment. For `ppp`, the PPPoE length is correct for each fragment. |

Every non-last fragment carries a multiple of 8 payload bytes, as RFC 791 requires.

With `fragment=N`, each worker keeps two pools of pre-built datagrams, one whole and one fragmented, and draws from the fragmented pool with probability N %. Even a small share like 2 % therefore gets the full variety of fragmented datagrams. The final line reports the share sent, for example `31,315 groups (1,602 fragmented = 5.12%)`.

### Mirroring to a second target

`mirror=TARGET` sends the identical traffic to a second target as well. Use it to compare what came out of a device under test with the raw generated traffic. TARGET is a Linux interface (Intel NIC, veth, dummy, …) or `nt:PORT` for a Napatech port. Repeat the option to mirror to several targets.

- **Live generation** (replay mode, and Napatech mode without `pcap`): every worker writes each frame to all targets in the same order, so all targets get the same frames in the same sequence. When one target's TX queue is full, the worker waits for it. The slowest target therefore sets the pace, and no target skips a frame.
- **From a pcap** (Napatech pcap replay, and Napatech `pcap`): the same file is replayed on every target at once, with `ntpcap_replay` for Napatech ports and `tcpreplay` for interfaces. Both follow the pcap timestamps. Each tool preloads the file first, so the targets can start a moment apart.

Example: generator on Napatech port 0 feeding the device under test, raw copy on `eno3`, both captured for comparison:

```bash
sudo tcpdump -i eno3 -w raw.pcap &                       # raw generated traffic
sudo tcpdump -i <dut-output-iface> -w after-dut.pcap &     # what came through the device
sudo python3 packet-mod.py napatech gre 0 1G fragment=5 mirror=eno3 duration=30
```

On a `dummy` interface the frames are dropped after `tcpdump` has seen them, which makes a dummy interface a cheap capture point for the raw copy at modest rates. Frames larger than the mirror interface's MTU (+14) are rejected by that interface and counted as send errors, so give it the same MTU as the primary.

### Saving live traffic to a pcap

To capture replay-mode output as a file, for example to replay it later with `tcpreplay`, send it through a veth pair and record the other end:

```bash
sudo ip link add veth0 type veth peer name veth1
sudo ip link set veth0 up && sudo ip link set veth1 up

sudo tcpdump -i veth1 -w vxlan-live.pcap -c 100000 &
sudo python3 packet-mod.py veth0 vxlan 200M fragment duration=10

sudo ip link del veth0
```

Keep the rate modest while capturing; `tcpdump` drops packets at multi-gigabit rates.

---

## Napatech mode: replay a pcap on a Napatech SmartNIC

```text
sudo python3 packet-mod.py napatech <file.pcap> <PORT> [SPEED | x=N | pps=N | topspeed]
                           [loop=N] [wire] [duration=S] [nocache] [keep] [mirror=TARGET ...]
```

Sends a pcap (for example one written by pcap mode) out of a Napatech port. The script rewrites the timestamps for the requested speed and hands the file to Napatech's `ntpcap_replay`. The adapter then reproduces the gaps between timestamps in hardware. With `TxTiming = RELATIVE`, the `ntservice.ini` default, the rate stays exact up to line rate, with no Python in the send path.

| Option | Meaning |
| --- | --- |
| `PORT` | Napatech port number. `ntpcap_replay -l` lists the TX-capable ports. |
| *(no speed)* | Original pcap timing. The file is passed through unchanged (pcapng works too). |
| `SPEED` | Bit rate with `K` / `M` / `G` suffix, counted on frame bytes like replay mode and `tcpreplay --mbps`. |
| `wire` | With `SPEED`: also count FCS + preamble + IFG (24 bytes per frame). `10G wire` = 10G line rate. |
| `x=N` | Original timing `N` times faster (`x=0.5` = half speed). |
| `pps=N` | Fixed packet rate. |
| `topspeed` | Back-to-back at the port's line rate. |
| `loop=N` | Passes over the file. Default 1; `0` = until Ctrl-C. |
| `duration=S` | Stop after `S` seconds. |
| `nocache` | Do not preload the file before sending (`ntpcap_replay -n`), for files larger than RAM. |
| `keep` | Write the retimed pcap next to the input as `<name>-out-nt-<speed>.pcap` and keep it. By default it is a temporary file in `/dev/shm`, deleted afterwards. |
| `mirror=TARGET` | Replay the same file on another interface (`tcpreplay`) or Napatech port (`nt:PORT`) at the same time. See [Mirroring to a second target](#mirroring-to-a-second-target). |

### Examples

```bash
# Original timing, once, on port 0
sudo python3 packet-mod.py napatech capture-out-vxlan.pcap 0

# 4 Gbit/s until Ctrl-C
sudo python3 packet-mod.py napatech capture-out-vxlan.pcap 0 4G loop=0

# Full 10G line rate for 60 s
sudo python3 packet-mod.py napatech capture-out-gre-fragmented.pcap 1 topspeed loop=0 duration=60

# 500k packets/s, 10 passes
sudo python3 packet-mod.py napatech capture-out-gtp.pcap 0 pps=500000 loop=10

# 10x faster than captured, and keep the retimed file to replay again later
sudo python3 packet-mod.py napatech capture.pcap 0 x=10 keep
```

Notes:

- With `TxTiming = ABSOLUTE` in `ntservice.ini`, the adapter sends on absolute timestamps instead, and the speed options do not apply in the same way. Keep the default `RELATIVE`.
- Timestamps are written in nanoseconds and accumulated without rounding drift, so the average rate is exact. The adapter's timing resolution (10 ns ticks with `TimestampFormat = NATIVE_UNIX`) only adds jitter on single gaps.
- Packets captured with a snaplen shorter than the frame are sent at their captured length, and the script warns about them.
- Frames above the adapter's `MaxFrameSize` (`ntservice.ini`) are not sent. Use pcap mode's `fragmented` option for oversized tunnel packets.

---

## Napatech mode: live traffic without a pcap

```text
sudo python3 packet-mod.py napatech <PROTOCOL> <PORT> <SPEED> [fragment[=N%]] [wire] [duration=S] [mtu=N] [workers=N]
                                    [mirror=TARGET ...] [pcap [pcapsize=MB] [loop=N] [nocache] [keep]]
```

This is [replay mode](#replay-mode-live-traffic-at-a-fixed-rate) on a Napatech port instead of a Linux interface. The protocols, random traffic and the `fragment`, `wire`, `duration`, `mtu` and `workers` options are the same. There are two ways to send:

| | Default: NTAPI library | With `pcap` |
| --- | --- | --- |
| How | Every worker opens its own TX stream in `libntapi` (via ctypes) and calls `NT_NetTxAddPacket` per frame. | `pcapsize` MB (default 512) of traffic is generated into a pcap in `/dev/shm`, timed for SPEED, then looped by `ntpcap_replay`. |
| Pacing | Software, per worker (like replay mode). | Hardware, from the pcap timestamps. |
| Max rate | Limited by Python: about 90k frames/s per worker, at most 16 workers (one TX host buffer each). | Line rate. |
| Uniqueness | Every fragment group has a unique (src IP, dst IP, IP ID) for the whole run. | Unique within one pass of the file; each loop repeats the same packets. |
| Stops | Ctrl-C or `duration=S`. | Ctrl-C, `duration=S` or `loop=N` passes (default 0 = until stopped). |

### Examples

```bash
# 1 Gbit/s of GRE on port 0 until Ctrl-C
sudo python3 packet-mod.py napatech gre 0 1G

# 1 Gbit/s of GRE with 2 % fragmented datagrams, mirrored to the Intel port enp59s0f1
sudo python3 packet-mod.py napatech gre 0 1G fragment=2 mirror=enp59s0f1

# 4 Gbit/s of fragmented VXLAN on port 1 for 60 s
sudo python3 packet-mod.py napatech vxlan 1 4G fragment duration=60

# 10 Gbit/s line rate of fragmented GRE from a 1 GB pre-built pcap
sudo python3 packet-mod.py napatech gre 0 10G wire fragment pcap pcapsize=1024

# Same, and keep the pcap (./generated-out-gre-fragmented-10000M.pcap) to replay later
sudo python3 packet-mod.py napatech gre 0 10G wire fragment pcap keep
sudo python3 packet-mod.py napatech generated-out-gre-fragmented-10000M.pcap 0 loop=0
```

Notes:

- Generated frames use the source MAC `02:00:00:00:00:01` and destination MAC `02:00:00:00:00:02`. The adapter appends the FCS.
- In the default mode, the NIC may send in small bursts as host-buffer segments fill. The average rate matches SPEED. Use `pcap` when the gaps between packets must be even.
- If SPEED is above what the workers manage, the end-of-run summary warns that the target was not sustained. Then use `pcap`.

---

## Layer stacks

Wherever a protocol is expected, a stack of layers joined with `+` also works. List the layers **outermost first**, the order they appear on the wire:

| Stack | On the wire |
| --- | --- |
| `vlan+vxlan` | Eth / 802.1Q / IPv4 / UDP / VXLAN / inner frame |
| `qinq+gre` | Eth / S-tag / C-tag / IPv4 / GRE / inner IP |
| `vxlan+gre` | Eth / IPv4 / UDP / VXLAN / Eth / IPv4 / GRE / inner IP (GRE inside VXLAN) |
| `vntag+qinq+nvgre` | Eth / VN-Tag / S-tag / C-tag / IPv4 / NVGRE / inner frame |

```bash
python3 packet-mod.py capture.pcap vlan+vxlan fragmented=10
sudo python3 packet-mod.py ens1 qinq+gre 2G fragment=5
sudo python3 packet-mod.py napatech vlan+gre+vxlan 0 1G
```

Rules:

- Each layer can be used once per stack, and `none` only on its own. At most 6 layers.
- **Fragmentation** happens at the outer IPv4 header of the **outermost IP tunnel**. L2 layers outside it (VLAN, QinQ, VN-Tag, FabricPath, TRILL, PPPoE) are repeated on every fragment, like a tag on each frame. With L2 layers only, the packet's own IPv4 header is fragmented, as in single-protocol mode.
- A layer inside a tunnel goes into the tunnel's payload. The tunnels keep their RFC behaviour: VXLAN and NVGRE strip an 802.1Q tag from their inner frame, so `vxlan+vlan` gives plain VXLAN. Tunnels that carry IP (GRE, GTP-U, LISP, L2TP) drop the inner Ethernet header together with any tag on it.
- Each layer gets its own random values (VNI, key, TEID, tags, …), and inner tunnels get their own outer addresses.

---

## Serve mode: API and web UI

```text
sudo python3 packet-mod.py serve [listen=HOST:PORT] [config=FILE.json] [uploads=DIR] [browse=DIR] [start]
```

Runs the live generator, or a pcap replay, under an HTTP API with a web UI. The defaults are `listen=0.0.0.0:8080`, no config file, and not started. Open `http://<host>:8080/` in a browser.

> **There is no authentication.** Anyone who can reach the port can start traffic on the box's interfaces. Run it only on a trusted, isolated lab network, or use `listen=127.0.0.1:8080` and an SSH tunnel.

- **Web UI**: live throughput, frames/s, fragmented share, errors, and a 10-minute throughput chart. You can edit the layer stack (add outermost or innermost, reorder, remove), the rate, wire overhead, fragment %, MTU, workers, duration and the targets (primary plus mirrors), then **Apply**.
- **Live changes**: layers, rate, `wire`, fragment % and MTU are applied to the running workers within about 0.2 s, with no restart. Group numbers keep counting, so (src IP, dst IP, IP ID) tuples stay unique across changes. Changing the targets, the number of workers (including a rate change that needs more workers) or the duration restarts the workers automatically. The response says which happened: `"applied_as": "live" | "restarted" | "saved"`.
- **Separate from the packet path**: the API and the stats sampler are threads in the main process, while the senders are their own processes (the replay-mode workers), so requests never slow sending. After a live change, new datagram pools are built gradually, using at most 10 % of a worker's time, so the rate holds while the variety fills in.
- **`config=FILE.json`**: settings are loaded from the file at start and written back after every change, so a restart picks up where you left off. `start` begins sending immediately.
- **Replaying a pcap** (**Replay a pcap** in the UI, `"mode": "pcap"` in the API): the chosen file is replayed on the same targets, with `ntpcap_replay` for Napatech ports and `tcpreplay` for interfaces. All targets replay the same file at the same time. Speeds: original timing, a bit rate, ×N, packets/s or top speed. Any speed other than original timing first rewrites the timestamps into a temporary copy in `/dev/shm`, in a background thread, so large files don't block the API. The UI shows the expected rate, the length of one pass, passes done, each tool's state and the tools' output. A replay cannot change while it runs, so changing its settings restarts it.
- **Choosing the file**, in three ways:
  - **Upload** from the browser, by drag and drop or a file picker, with a progress bar. Files are streamed to `uploads=DIR` (default `uploads/` next to the script) and checked: anything that isn't a pcap or pcapng is rejected and deleted. Names are reduced to a plain file name, so they can't escape the folder.
  - **Uploaded files**: the list of earlier uploads, to select or delete.
  - **Browse server**: a file browser over the server's folders that lists folders and `.pcap`, `.pcapng`, `.cap` and `.dmp` files only, under `browse=DIR` (default `/`). Selecting a file shows its format, size, packet count, captured duration and average rate.
- **Hosting the UI elsewhere**: `web/index.html` is one static file. Served from another host, it talks to the API given by `?api=http://<server>:8080`; the API sends CORS headers.

### Settings

| Key | Example | Meaning |
| --- | --- | --- |
| `mode` | `"generate"` | `generate` (live generator) or `pcap` (replay a file) |
| `layers` | `["vlan", "vxlan"]` | Layer stack, outermost first; `["none"]` for plain IP |
| `rate` | `"1G"`, `"400M"`, `250000000` | Bits per second |
| `wire` | `false` | Count FCS + preamble + IFG (24 B per frame) in the rate |
| `fragment_percent` | `5` | Share of datagrams that are fragmented, 0–100 |
| `mtu` | `1500` | IP MTU, 576–16000 |
| `workers` | `0` | Sender processes, `0` = automatic (at most 16 with a Napatech target) |
| `targets` | `["nt:0", "eno3"]` | First = primary; the rest get an identical copy of every frame |
| `duration` | `0` | Stop after N seconds; `0` = until stopped |
| `pcap_file` | `"/data/capture.pcapng"` | File to replay in `pcap` mode (an absolute path on the server) |
| `pcap_speed` | `"original"`, `"4G"`, `"x=10"`, `"pps=100000"`, `"topspeed"` | Replay speed |
| `loop` | `1` | Passes over the file; `0` = until stopped |
| `nocache` | `false` | Don't preload the file (`ntpcap_replay -n`, no `tcpreplay --preload-pcap`) |

Settings that don't apply to the current mode are kept and ignored, so switching modes back and forth loses nothing.

### API

| Method and path | Body | Does |
| --- | --- | --- |
| `GET /api/state` | | Running?, settings, latest stats, workers, targets |
| `GET /api/stats?since=T` | | 1-second samples newer than Unix time `T` (last 10 minutes) |
| `GET /api/config` | | Current settings |
| `PUT /api/config` | all settings | Replace the settings (live if running) |
| `PATCH /api/config` | some settings | Change only those, e.g. `{"rate": "2G"}` |
| `POST /api/start` | optional settings | Start sending, after applying the body |
| `POST /api/stop` | | Stop sending |
| `POST /api/layers` | `{"layer": "vlan", "position": 0}` | Insert a layer; position 0 = outermost |
| `DELETE /api/layers/<pos or name>` | | Remove a layer |
| `GET /api/protocols` | | Available layers, with kind (`l2` / `ip-tunnel`) |
| `GET /api/targets` | | Interfaces and Napatech ports |
| `GET /api/files` | | Uploaded pcaps and the upload folder |
| `POST /api/files?name=F[&select=1]` | the file, as the raw request body | Upload a pcap or pcapng. `select=1` also switches to `pcap` mode with this file |
| `DELETE /api/files/F` | | Delete an uploaded file (refused while it is being replayed) |
| `GET /api/browse?path=D` | | Folders and pcap files in `D` (within `browse=DIR`) |
| `GET /api/pcapinfo?path=F` | | Format, size, packets, captured duration and average rate of a capture (a scan of at most 3 s; `partial` if cut short) |

Errors return HTTP 400 (bad settings), 409 (already running) or 404, with `{"error": "..."}`.

```bash
API=http://lab-host:8080
curl -X POST $API/api/start -d '{"layers": ["vlan", "vxlan"], "rate": "1G", "fragment_percent": 5, "targets": ["nt:0", "eno3"]}'
curl -X PATCH $API/api/config -d '{"rate": "2G", "fragment_percent": 2}'     # live
curl -X POST $API/api/layers -d '{"layer": "qinq", "position": 0}'           # QinQ outermost, live
curl -X DELETE $API/api/layers/vlan                                          # live
curl $API/api/state
curl -X POST $API/api/stop

# upload a capture, select it, replay it at 2 Gbit/s on Napatech port 0 and eno3, 10 passes
curl -X POST "$API/api/files?name=capture.pcapng&select=1" --data-binary @capture.pcapng
curl -X POST $API/api/start -d '{"pcap_speed": "2G", "loop": 10, "targets": ["nt:0", "eno3"]}'
```

---

## Configuration (.env)

Values that used to be hard-coded are read from `.env` next to `packet-mod.py`. The file is tracked in git and lists every key with its default and a comment. Edit it to change, for example, the server port without touching the code:

```bash
# .env
PMOD_SERVE_PORT=9090
PMOD_DEFAULT_TARGETS=nt:0,eno3
```

Every key starts with `PMOD_`. A value is taken from the first of these that sets it:

1. command-line arguments (`listen=`, `uploads=`, `browse=`, `mtu=`, ...)
2. the real environment, e.g. `PMOD_SERVE_PORT=9000 python3 packet-mod.py serve`
3. the `.env` file
4. the default in the code

To use another file, set `PMOD_ENV_FILE=/path/to/lab.env`; packet-mod exits if that file can't be read. The file format is `KEY=VALUE` per line. Comments start with `#`, and `export` prefixes and quotes are allowed. Relative paths are resolved against the script's folder. A bad value, such as a non-numeric port or a malformed MAC, stops packet-mod with an error that names the key.

| Group | Keys |
| --- | --- |
| Serve mode | `SERVE_HOST`, `SERVE_PORT`, `SERVE_CONFIG`, `SERVE_AUTOSTART`, `SERVE_HISTORY`, `WEB_DIR`, `UPLOAD_DIR`, `BROWSE_ROOT`, `PCAP_EXTENSIONS`, `PCAP_INFO_SECONDS`, `TOOL_LOG_LINES` |
| Serve-mode starting settings | `DEFAULT_MODE`, `DEFAULT_LAYERS`, `DEFAULT_RATE`, `DEFAULT_WIRE`, `DEFAULT_FRAGMENT_PERCENT`, `DEFAULT_WORKERS`, `DEFAULT_TARGETS`, `DEFAULT_DURATION`, `DEFAULT_PCAP_FILE`, `DEFAULT_PCAP_SPEED`, `DEFAULT_LOOP`, `DEFAULT_NOCACHE` |
| Generator | `DEFAULT_MTU`, `DST_MAC`, `SRC_MAC`, `WIRE_OVERHEAD`, `MIN_FRAME`, `FPS_PER_WORKER`, `POOL_*`, `STATS_INTERVAL`, `SEND_RETRY_SLEEP`, `MAX_LAYERS`, `TUNNEL_BUDGET`, `L2_LAYER_BUDGET` |
| Pcap mode | `FRAGMENT_PERCENT` (default share for `fragmented`), `MIN_FIRST_FRAGMENT`, `QINQ_S_TPID` |
| Napatech | `NAPATECH_PATH` (the `NAPATECH3_PATH` variable wins if set), `NT_MAX_TX_STREAMS`, `NT_PCAP_SIZE_MB`, `NT_TX_TIMEOUT_MS`, `NT_PROBE_TIMEOUT`, `TMP_DIR` |

`.env` is tracked, so don't put passwords or tokens in it. For per-machine changes, use the environment or a separate `PMOD_ENV_FILE`.

## How it works

### Shared protocol builders

Each protocol is a function `add_<name>(pkt, raw, ctx) -> bytes`. It takes the original frame bytes and a **context** dict of random values (`make_context`) and returns the new frame. Headers are packed with `struct`. Scapy is used to read pcaps and to build the outer Eth/IPv4/UDP for IP tunnels. Both modes call these same functions.

To add a protocol:

1. Write `add_<name>(pkt, raw, ctx)`.
2. Add any random values it needs to `make_context`.
3. Register it in the `PROTOCOLS` dict.
4. Add it to `L2_ONLY` if it has no outer IP header.

It then works in both pcap and replay mode.

### Pcap mode

1. Reads the whole capture with Scapy (`rdpcap`) and checks that it is Ethernet.
2. Builds **one** context for the run.
3. Passes each packet's original bytes to the protocol function.
4. In fragmented mode, `fragment_ipv4` splits the IPv4 packet either *after* encapsulation (IP tunnels, so the outer header is fragmented) or *before* tagging (L2 tags).
5. Writes a classic pcap with its own small writer (`write_pcap`), keeping the original timestamps.

### Replay mode

- **Pre-built pool.** Each worker process builds a pool of 1024 datagrams (`REPLAY_POOL_SIZE`). Each one has a random inner packet, a fresh context and the protocol function applied. Building goes through Scapy and takes about 1 ms per datagram, so the pool is built up front. One entry is replaced every 1024 groups (`REPLAY_REFRESH_EVERY`), so the mix keeps changing without taking CPU from sending.
- **Patch at send time.** Only the outer IPv4 ID, source, destination and header checksum change per group. The IPv4 checksum is updated from a precomputed partial sum.
- **Incremental L4 checksum fix.** Changing the IP addresses invalidates any UDP/TCP checksum that covers them, through the pseudo-header. The tool corrects it incrementally as in RFC 1624: the outer UDP checksum for IP tunnels, and the inner UDP/TCP checksum for L2 tags.
- **Unique fragment IDs.** Group number `n` is mapped through a bijection modulo 2⁴⁸ (`n * 0x9E3779B97F4B`). The result is split into IP ID (16 bits), source (24 bits) and destination (8 bits), so no tuple repeats.
- **Parallel workers.** Each process re-seeds Python's `random` after `fork`, so workers don't produce identical traffic. Each opens its own raw `AF_PACKET` socket (with `PACKET_QDISC_BYPASS` and a 4 MB send buffer) and takes every *N*-th group number. Each worker gets an equal share of the target rate.
- **Pacing.** Workers track the bits sent against `rate × elapsed time`. They sleep or spin-wait when ahead. When more than 100 ms behind, they drop the backlog instead of bursting to catch up. Send-queue-full errors (`ENOBUFS`, `EAGAIN`) are retried.
- **Stats.** Workers publish counters to shared memory every 200 ms. The parent prints a rate line every second and a summary at exit.

---

## Verifying the output

```bash
# Summary view
tshark -r capture-out-vxlan.pcap

# Full protocol stack of each packet
tshark -r capture-out-vxlan.pcap -T fields -e frame.protocols

# Detailed decode of the first packet, with IP reassembly and checksum validation
tshark -r capture-out-gre-fragmented.pcap -o ip.defragment:TRUE \
       -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE -V -c 1
```

Wireshark decodes VXLAN (4789), GENEVE (6081), LISP (4341), L2TP (1701) and GTP-U (2152) on their standard ports automatically.

Known false alarms in Wireshark/tshark:

- **Summary looks unchanged.** The one-line summary shows the innermost protocol tshark can decode. If the input capture was itself a tunnel or a fragment, the summary can look the same as before. Use `-T fields -e frame.protocols` to see the full stack.
- **FabricPath "IPv4 total length exceeds packet length".** Wireshark's FabricPath dissector assumes every frame ends with a 4-byte FCS and cuts it off. The generated frames carry no FCS, as is normal for captures, so the dissector reports a length error on otherwise correct packets.
- **"Malformed" DNS, SIP, etc. in replay traffic.** Inner UDP/TCP packets go to well-known ports (53, 5060, …) but carry random payload, so the application-layer dissectors complain.

---

## Limitations

- Serve mode has no authentication or TLS. The file browser can list folders and pcap files anywhere under `browse=DIR`, which defaults to `/`, so restrict it with `browse=/data/pcaps` on shared networks.
- In pcap replay mode the UI shows the expected rate from the file and the speed setting, not a measured rate. The replay tools pace the traffic and print their own totals in the tool output.
- Wireshark's FabricPath (`cfp`) dissector reports TCP and ICMP checksum errors on FabricPath frames, and does not reassemble fragments behind it. The packets themselves are correct; Scapy verifies them. This is a dissector quirk.
- IPv4 outer headers only; there is no IPv6 underlay.
- Pcap mode input must be an Ethernet capture. Other link types (Linux cooked/SLL, raw IP, 802.11) are rejected.
- Pcap mode loads the whole capture into memory, so very large files need a lot of RAM.
- Pcap mode does not enforce an MTU. Encapsulation adds 4–58 bytes per packet, so full-size input packets can exceed 1500 bytes. Use `fragmented` mode or an interface with a larger MTU when replaying.
- In pcap mode with `fragmented`, each selected packet is split into exactly two fragments.
- Replay mode is Linux-only and needs root or `CAP_NET_RAW`. The maximum rate depends on CPU count and NIC driver, since it is pure Python using `send()` with no kernel-bypass.
- Napatech mode needs Ethernet pcaps and the Napatech 3GD tools. It sends on one port per run. Live generation through the library is limited by Python (about 90k frames/s per worker, 16 workers); use `pcap` for line rate.
- Replay mode reuses a pool of 1024 pre-built datagrams per worker that changes slowly. Outer IP addresses and IP IDs are unique per group, but inner flows and tunnel values repeat while an entry stays in the pool.

---

## Contributing

Issues and pull requests are welcome, especially for new encapsulations (MPLS, VXLAN-GPE, IPv6 underlays, …), test pcaps, and performance improvements to the sender.

New protocols only need an `add_<name>` function; see [Shared protocol builders](#shared-protocol-builders).

## License

<!-- TODO: choose a license (e.g. MIT, Apache-2.0, GPL-3.0), add a LICENSE file, and reference it here. -->
To be decided.
