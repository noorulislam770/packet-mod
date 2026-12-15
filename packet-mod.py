#!/usr/bin/env python3
"""
packet-mod.py - add an extra layer / tunnel to every packet in a pcap.

Usage:
    python3 packet-mod.py file.pcap PROTOCOL [fragmented[=N%]]
    python3 packet-mod.py IFACE PROTOCOL SPEED [fragment[=N%]] [wire] [duration=S] [mtu=N] [workers=N]
                          [mirror=TARGET ...]
        (replay mode, see "Replay mode" below)
    python3 packet-mod.py napatech file.pcap PORT [SPEED | x=N | pps=N | topspeed] [loop=N] [wire]
                          [duration=S] [nocache] [keep] [mirror=TARGET ...]
    python3 packet-mod.py napatech PROTOCOL PORT SPEED [fragment[=N%]] [wire] [duration=S] [mtu=N]
                          [workers=N] [mirror=TARGET ...] [pcap [pcapsize=MB] [loop=N] [nocache] [keep]]
    TARGET is nt:PORT (a Napatech port) or a network interface name.
        (napatech mode, see "Napatech mode" below)
    python3 packet-mod.py serve [listen=HOST:PORT] [config=FILE.json] [uploads=DIR] [browse=DIR] [start]
        (HTTP API + web UI, see "Serve mode" below)

PROTOCOL can also be a stack of layers joined with "+", OUTERMOST FIRST: "vlan+vxlan" is
VXLAN traffic with an 802.1Q tag on the outer frame, "vxlan+gre" is GRE carried inside
VXLAN. Each layer at most once; "none" only alone. Fragmentation happens at the outer
IPv4 header of the outermost IP tunnel; L2 layers outside it are added to every fragment.

PROTOCOL is one of:
    vlan        IEEE 802.1Q tag
    qinq        IEEE 802.1ad QinQ: S-tag (0x88A8) + C-tag (0x8100). A frame that already has
                an 802.1Q tag only gets the S-tag pushed on top (its tag becomes the C-tag).
    vntag       Cisco VN-Tag (ethertype 0x8926)
    fabricpath  Cisco FabricPath (16-byte MAC-in-MAC header, ethertype 0x8903)
    nvgre       NVGRE, RFC 7637 (Eth / IPv4 / GRE 0x6558 / original frame)
    l2tp        L2TPv2 data message, RFC 2661 (Eth / IPv4 / UDP 1701 / L2TP / PPP / IP)
    ppp         PPPoE session + PPP, RFC 2516 / RFC 1661 (ethertype 0x8864)
    lisp        LISP data plane, RFC 9300 (Eth / IPv4 / UDP 4341 / LISP / IP)
    geneve      GENEVE, RFC 8926 (Eth / IPv4 / UDP 6081 / GENEVE / original frame)
    trill       TRILL, RFC 6325 (outer Eth, ethertype 0x22F3, TRILL header, inner frame)
    vxlan       VXLAN, RFC 7348 (Eth / IPv4 / UDP 4789 / VXLAN / original frame)
    gre         GRE with key + sequence number, RFC 2784 / RFC 2890 (Eth / IPv4 / GRE / original IP packet)
    gtp         GTPv1-U G-PDU, 3GPP TS 29.281 (Eth / IPv4 / UDP 2152 / GTP-U / original IP packet)

fragmented[=N%] (optional third argument):
    Randomly pick about 40% of the packets (FRAGMENT_PROBABILITY), or N% with
    fragmented=N (fragmented=5, fragmented=0.5%), and split each into two IPv4 fragments.
      * IP based tunnels (nvgre, gre, l2tp, lisp, geneve, vxlan, gtp): the OUTER IPv4
        packet is fragmented. Fragment 1 = outer IP header + UDP/GRE + tunnel header +
        the start of the inner packet (MF=1). Fragment 2 = outer IP header + the
        remaining payload only, with no UDP or tunnel header.
      * other modes (vlan, qinq, vntag, fabricpath, trill, ppp): the packet's own IPv4
        header is fragmented the same way and the tag is added to each fragment.
    DF is cleared on the fragmented packets. IPv6, IP options and packets that are
    already fragments are left alone.

Output goes next to the input file as <name>-out-<protocol>.pcap, e.g.
file-out-vlan.pcap (file-out-vxlan-fragmented.pcap in fragmented mode). If that
file already exists, a counter is added (file-out-vlan-1.pcap, file-out-vlan-2.pcap,
...) so nothing is overwritten.

Notes:
  * All random values (MACs, IPs, VNIs, keys, ...) are generated once per run so
    the whole capture forms one coherent tunnel / tag set.
  * L2TP, PPP, LISP, GRE and GTP carry IP, so non-IP frames (ARP, LLDP, ...) are
    copied through unchanged.
  * NVGRE and VXLAN strip an 802.1Q tag from the inner frame (RFC 7637 3.3, RFC 7348 6.1).
  * A packet that already carries the layer is copied through unchanged.

Replay mode (no input pcap):
    python3 packet-mod.py ens1 gre 4G
    python3 packet-mod.py ens1 gre 4G fragment
    python3 packet-mod.py ens1 vxlan 800M fragment duration=60

    Generates random traffic of the chosen tunnel / tag and sends it on IFACE at SPEED
    until Ctrl-C (or duration=S). The tunnel / tag headers come from the same functions
    as the pcap mode; the inner packets are random IPv4 (and some IPv6) UDP / TCP / ICMP
    with valid checksums, and every pre-built datagram gets fresh random field values
    (VNI, key, TEID, MACs, ...). PROTOCOL can also be "none" (plain IP traffic).
    Needs root (AF_PACKET).
      SPEED      K / M / G suffix, bits per second (4G = 4,000,000,000). Counted on frame
                 bytes like tcpreplay -M; add "wire" to count FCS + preamble + IFG too.
      fragment   every datagram is split into fragments at the MTU, so the sender emits
                 groups of 2-4 fragments that reassemble into one valid packet.
                 fragment=N (fragment=5, fragment=2%, fragment=0.5) fragments only N% of
                 the datagrams, picked at random; the rest are whole packets up to the MTU.
                 The end-of-run line reports the share actually sent.
                   * IP based tunnels: the OUTER IPv4 packet is fragmented (fragment 1 =
                     outer IP + UDP/GRE + tunnel header + start of the inner packet, the
                     rest only outer IP + payload). The inner packet is not touched.
                   * vlan, qinq, vntag, fabricpath, trill, ppp, none: the packet's own IPv4
                     packet is fragmented and the tag is added to every fragment.
                 Every fragment group has its own (src IP, dst IP, IP ID) tuple: the group
                 number is mapped through a bijection, so no tuple is ever repeated, even
                 across the parallel sender processes. UDP / TCP checksums are corrected
                 for the group's addresses.
      mtu=N      IP MTU used for sizing and fragmenting (default 1500; PPPoE takes 8 bytes
                 off it). Outer IPv4 only.
      workers=N  sender processes (default: picked from SPEED, at most one per cpu).
      mirror=TARGET  also send every frame, unchanged and in the same order, to TARGET
                 (another interface, or nt:PORT for a Napatech port); repeat for more targets.
                 For side-by-side analysis: capture what went through the device under
                 test and compare it with what the mirror target saw. The workers wait for
                 a full TX queue on any target, so the slowest target sets the pace.

Napatech mode (replay a pcap on a Napatech SmartNIC port):
    python3 packet-mod.py napatech capture-out-vxlan.pcap 0               # original timing
    python3 packet-mod.py napatech capture-out-vxlan.pcap 0 4G loop=0     # 4 Gbit/s until Ctrl-C
    python3 packet-mod.py napatech capture-out-gre.pcap 1 topspeed loop=100

    The pcap is rewritten with nanosecond timestamps spaced for the requested speed and
    handed to Napatech's ntpcap_replay. With TxTiming = RELATIVE (the ntservice.ini
    default) the adapter reproduces the gaps between timestamps, so the pacing is done
    in hardware, not by Python. Needs the Napatech 3GD software with ntservice running
    (ntpcap_replay is looked up in $NAPATECH3_PATH/bin, /opt/napatech3/bin, then $PATH).
      PORT        Napatech port number (see: ntpcap_replay -l)
      (no speed)  original pcap timing; the file is passed through unchanged (pcapng too)
      SPEED       K / M / G bits per second on frame bytes, as in replay mode; "wire" adds
                  FCS + preamble + IFG (24 bytes per frame)
      x=N         original timing N times faster (x=0.5 = half speed)
      pps=N       fixed packet rate
      topspeed    back-to-back at the port's line rate
      loop=N      passes over the file (default 1, 0 = until Ctrl-C)
      duration=S  stop after S seconds
      nocache     do not preload the file on the adapter side (for files larger than RAM)
      keep        keep the retimed pcap next to the input (<name>-out-nt-<speed>.pcap)
                  instead of a temporary file in /dev/shm
      mirror=TARGET  replay the same file on TARGET at the same time: tcpreplay for an
                  interface, another ntpcap_replay for nt:PORT. Both follow the pcap
                  timestamps; each tool preloads the file first, so starts may differ a little.

    Random traffic on a Napatech port (no pcap), same generator and options as replay mode:
    python3 packet-mod.py napatech gre 0 1G
    python3 packet-mod.py napatech vxlan 1 4G fragment duration=60
    python3 packet-mod.py napatech gre 0 10G fragment pcap               # pre-built pcap
    python3 packet-mod.py napatech gre 0 1G fragment=5 mirror=eno3       # 5 % fragmented, + eno3
      default     every worker opens its own libntapi TX stream (NT_NetTxAddPacket) and
                  paces itself in software, like replay mode. (src, dst, IP ID) stays
                  unique for the whole run. At most 16 workers (one TX host buffer each).
      pcap        generate pcapsize=MB (default 512) of traffic into a pcap in /dev/shm,
                  timed for SPEED, and loop it with ntpcap_replay until Ctrl-C /
                  duration=S / loop=N passes. The adapter paces it, so line rate is easy,
                  but each pass repeats the same packets: tuples are unique per pass only.
                  nocache, keep (pcap kept as ./generated-out-<protocol>-<speed>.pcap) and
                  mirror work as above.

Serve mode (HTTP API + web UI):
    python3 packet-mod.py serve                                  # http://0.0.0.0:8080/
    python3 packet-mod.py serve listen=127.0.0.1:9000 config=settings.json start

    Runs the live generator (replay-mode engine, any targets incl. nt:PORT and mirrors)
    under an HTTP API with a web UI at "/". Layers, rate, wire, fragment %, and mtu
    change live while sending: the workers pick them up within ~0.2 s; changing the
    targets or the number of workers restarts the workers. The API runs in threads of
    the main process and the senders in their own processes, so the API never slows
    the packet path. config=FILE loads the settings at start and saves every change.
    With "mode": "pcap" it replays a capture file instead, on the same targets
    (ntpcap_replay for nt:PORT, tcpreplay for interfaces) at original timing, a bit rate,
    x=N, pps=N or topspeed. The file is uploaded through the UI / POST /api/files (kept in
    uploads=DIR, default ./uploads next to the script) or picked with the server-side
    file browser, which shows folders and pcap / pcapng files under browse=DIR (default /).
    There is NO authentication: run it on trusted lab networks only.
      GET /api/state, GET /api/stats?since=T, GET|PUT|PATCH /api/config,
      POST /api/start, POST /api/stop, POST /api/layers, DELETE /api/layers/<pos|name>,
      GET /api/protocols, GET /api/targets, GET|POST /api/files, DELETE /api/files/<name>,
      GET /api/browse?path=D, GET /api/pcapinfo?path=F      (GET /api lists them)
"""
import errno
import math
import multiprocessing as mp
import os
import random
import signal
import socket
import struct
import sys
import time
import zlib

from scapy.all import rdpcap, Ether, IP, UDP, GRE, Raw


# --------------------------------------------------------------------------
# configuration: .env next to the script (or $PMOD_ENV_FILE), then the environment
# --------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def load_env_file(path):
    """Read KEY=VALUE lines into os.environ without overriding variables that are already set,
    so `PMOD_SERVE_PORT=9000 packet-mod.py serve` beats the file. Supports comments (#),
    blank lines, an optional 'export ' prefix and single / double quotes."""
    try:
        f = open(path)
    except OSError:
        return False
    with f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].lstrip()
            key, sep, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if not sep or not key.replace("_", "").isalnum():
                sys.exit("%s:%d: expected KEY=VALUE, got: %s" % (path, n, line))
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            elif value.startswith("#"):
                value = ""                                         # KEY=   # comment: empty value
            elif " #" in value:
                value = value.split(" #", 1)[0].rstrip()          # trailing comment on an unquoted value
            if key not in os.environ:
                os.environ[key] = value
                ENV_FROM_FILE.add(key)
    return True


ENV_FROM_FILE = set()                    # keys that came from the file, not the real environment
ENV_FILE = os.environ.get("PMOD_ENV_FILE") or os.path.join(SCRIPT_DIR, ".env")
if not load_env_file(ENV_FILE) and os.environ.get("PMOD_ENV_FILE"):
    sys.exit("PMOD_ENV_FILE=%s cannot be read" % ENV_FILE)


def env(name, default, kind=str):
    """Typed PMOD_<name> setting. kind: str, int, float, bool, "mac", "list", "path" (relative to
    the script folder). Exits with a clear message on a bad value."""
    raw = os.environ.get("PMOD_" + name)
    if raw is None or raw.strip() == "":
        raw = default if isinstance(default, str) else None
        if raw is None:
            return default
    raw = raw.strip()
    try:
        if kind is int:
            return int(raw, 0)                   # 1024, 0x88A8, ...
        if kind is float:
            return float(raw)
        if kind is bool:
            if raw.lower() not in ("1", "0", "true", "false", "yes", "no", "on", "off"):
                raise ValueError("expected true / false")
            return raw.lower() in ("1", "true", "yes", "on")
        if kind == "mac":
            parts = raw.replace("-", ":").split(":")
            if len(parts) != 6 or not all(len(p) == 2 for p in parts):
                raise ValueError("expected a MAC address like 02:00:00:00:00:01")
            bytes.fromhex("".join(parts))
            return ":".join(parts).lower()
        if kind == "list":
            return [x for x in raw.replace(",", " ").split() if x]
        if kind == "path":
            return raw if os.path.isabs(raw) else os.path.join(SCRIPT_DIR, raw)
        return raw
    except ValueError as e:
        sys.exit("bad PMOD_%s=%r in %s or the environment: %s" % (name, raw, ENV_FILE, e))

VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
S_TAG_TPIDS = (0x88A8, 0x9100)   # outer (service) tag of a QinQ frame: 802.1ad and the legacy 0x9100
QINQ_S_TPID = env("QINQ_S_TPID", 0x88A8, int)                      # TPID written for the QinQ S-tag (IEEE 802.1ad)
FRAGMENT_PROBABILITY = env("FRAGMENT_PERCENT", 40.0, float) / 100   # share fragmented by a bare "fragmented"
MIN_FIRST_FRAGMENT = env("MIN_FIRST_FRAGMENT", 32, int)             # first fragment carries at least this many payload bytes
L2_ONLY = ("vlan", "qinq", "dot1ad", "none", "vntag", "fabricpath", "trill", "ppp", "pppoe")   # no outer IP header


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def rand_mac():
    first = (random.randint(0, 255) & 0xFC) | 0x02   # unicast, locally administered
    return ":".join("%02x" % b for b in [first] + [random.randint(0, 255) for _ in range(5)])
def add_none(pkt,raw,ctx):
    return raw

def rand_ip():
    return "10.%d.%d.%d" % (random.randint(0, 255), random.randint(0, 255), random.randint(1, 254))


def raw_bytes(pkt):
    """Original captured bytes of a packet."""
    orig = getattr(pkt, "original", None)
    return bytes(orig) if orig else bytes(pkt)


def flow_hash(raw):
    """Stable per-flow value (MAC pair) used for GRE FlowID / UDP source port entropy."""
    return zlib.crc32(raw[:12])


def internet_checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def l2_info(raw):
    """Return (L2 header length incl. final ethertype, final ethertype), skipping VLAN tags."""
    off = 12
    et = struct.unpack("!H", raw[off:off + 2])[0]
    while et in VLAN_TPIDS and off + 6 <= len(raw):
        off += 4
        et = struct.unpack("!H", raw[off:off + 2])[0]
    return off + 2, et


def strip_vlan(raw):
    """Remove 802.1Q / 802.1ad tags from an Ethernet frame."""
    l2_len, _ = l2_info(raw)
    return raw[:12] + raw[l2_len - 2:]


def get_l3(raw):
    """Return (l2_len, ethertype, ip_packet_bytes) for IPv4/IPv6 frames, else None."""
    l2_len, et = l2_info(raw)
    data = raw[l2_len:]
    if et == 0x0800 and len(data) >= 20:
        total = struct.unpack("!H", data[2:4])[0]
        return l2_len, et, (data[:total] if total >= 20 else data)
    if et == 0x86DD and len(data) >= 40:
        plen = struct.unpack("!H", data[4:6])[0]
        return l2_len, et, (data[:40 + plen] if plen else data)
    return None


def has_udp_port(pkt, ports):
    return pkt.haslayer(UDP) and (pkt[UDP].sport in ports or pkt[UDP].dport in ports)


def ip_encap(ctx, proto, payload):
    """Outer Ethernet + IPv4 (given protocol number) + payload."""
    p = (Ether(src=ctx["mac_src"], dst=ctx["mac_dst"]) /
         IP(src=ctx["ip_src"], dst=ctx["ip_dst"], proto=proto, ttl=64, flags=ctx["ip_flags"],
            id=random.randint(0, 0xFFFF)) /
         Raw(payload))
    return bytes(p)


def udp_encap(ctx, sport, dport, payload, chksum=None):
    """Outer Ethernet + IPv4 + UDP + payload (checksums computed by scapy unless chksum is given)."""
    p = (Ether(src=ctx["mac_src"], dst=ctx["mac_dst"]) /
         IP(src=ctx["ip_src"], dst=ctx["ip_dst"], ttl=64, flags=ctx["ip_flags"],
            id=random.randint(0, 0xFFFF)) /
         UDP(sport=sport, dport=dport, chksum=chksum) /
         Raw(payload))
    return bytes(p)


def output_path(in_path, tag):
    """<input>-out-<tag>.pcap, or <input>-out-<tag>-<n>.pcap with the first free n >= 1."""
    base = os.path.splitext(in_path)[0] + "-out-" + tag
    path = base + ".pcap"
    n = 1
    while os.path.exists(path):
        path = "%s-%d.pcap" % (base, n)
        n += 1
    return path


def write_pcap(path, frames):
    """Classic little-endian pcap, link type 1 (Ethernet). frames = [(time in us, bytes)]."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for t_us, frame in frames:
            sec, usec = divmod(t_us, 1000000)
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            f.write(frame)


def entropy_port(raw):
    """UDP source port in the dynamic range, derived from the inner flow."""
    return 49152 + flow_hash(raw) % 16384


def fragment_ipv4(frame):
    """
    Split the IPv4 packet in an Ethernet frame into two fragments (RFC 791).
    Fragment 1 = IP header + the first `cut` payload bytes (MF=1); fragment 2 = a copy
    of the IP header + the remaining payload. `cut` is a random multiple of 8 and at
    least MIN_FIRST_FRAGMENT, so fragment 1 holds the complete L4 / tunnel header.
    Returns [frame] unchanged if it can't be fragmented (not IPv4, IP options,
    already a fragment, truncated capture, or too small).
    """
    l2_len, et = l2_info(frame)
    if et != 0x0800 or len(frame) < l2_len + 20:
        return [frame]
    ip = frame[l2_len:]
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack("!H", ip[2:4])[0]
    if ihl != 20 or total < 20 or total > len(ip) or struct.unpack("!H", ip[6:8])[0] & 0x3FFF:
        return [frame]
    payload = ip[ihl:total]
    cuts = list(range(MIN_FIRST_FRAGMENT, len(payload), 8))
    if not cuts:
        return [frame]
    cut = random.choice(cuts)
    ident = ip[4:6] if ip[4:6] != b"\0\0" else struct.pack("!H", random.randint(1, 0xFFFF))
    frags = []
    for offset, chunk, more in ((0, payload[:cut], 1), (cut, payload[cut:], 0)):
        hdr = bytearray(ip[:ihl])
        hdr[2:4] = struct.pack("!H", ihl + len(chunk))
        hdr[4:6] = ident                                             # same ID in both fragments
        hdr[6:8] = struct.pack("!H", (more << 13) | (offset // 8))   # DF=0, MF, offset in 8-byte units
        hdr[10:12] = b"\0\0"
        hdr[10:12] = struct.pack("!H", internet_checksum(bytes(hdr)))
        frags.append(frame[:l2_len] + bytes(hdr) + chunk)
    return frags


def fabricpath_addr(endnode, switch_id, sub_switch_id, lid):
    """
    48-bit FabricPath outer address:
      EndnodeID[5:0] | U/L=1 | I/G=0 | EndnodeID[7:6] | RSVD | OOO/DL |
      Switch ID (12) | Sub-Switch ID (8) | LID (16)
    """
    b0 = ((endnode & 0x3F) << 2) | 0x02
    b1 = (((endnode >> 6) & 0x03) << 6) | ((switch_id >> 8) & 0x0F)
    b2 = switch_id & 0xFF
    return struct.pack("!BBBBH", b0, b1, b2, sub_switch_id, lid)


# --------------------------------------------------------------------------
# per-run random values
# --------------------------------------------------------------------------
def make_context(fragmented):
    sw_dst, sw_src = random.sample(range(1, 4095), 2)
    nick_egress, nick_ingress = random.sample(range(1, 0xFFC0), 2)
    return {
        # outer addressing for the IP based tunnels; DF must be off if they get fragmented
        "mac_src": rand_mac(), "mac_dst": rand_mac(),
        "ip_src": rand_ip(), "ip_dst": rand_ip(),
        "ip_flags": 0 if fragmented else "DF",
        # 802.1Q
        "vlan_id": random.randint(2, 4094), "vlan_pcp": random.randint(0, 7),
        # 802.1ad QinQ: S-tag (service) + C-tag (customer)
        "qinq_svid": random.randint(2, 4094), "qinq_spcp": random.randint(0, 7),
        "qinq_cvid": random.randint(2, 4094), "qinq_cpcp": random.randint(0, 7),
        # VN-Tag
        "vn_dvif": random.randint(1, 0x3FFF), "vn_svif": random.randint(1, 0xFFF),
        # FabricPath
        "fp_dst": fabricpath_addr(random.randint(0, 255), sw_dst, random.randint(0, 255), random.randint(1, 0xFFFF)),
        "fp_src": fabricpath_addr(random.randint(0, 255), sw_src, random.randint(0, 255), random.randint(1, 0xFFFF)),
        "fp_ftag": random.randint(1, 1023), "fp_ttl": random.randint(8, 32),
        # NVGRE (VSID 0-0xFFF and 0xFFFFFF are reserved)
        "nvgre_vsid": random.randint(0x1000, 0xFFFFFE),
        # L2TP / PPPoE
        "l2tp_tid": random.randint(1, 0xFFFF), "l2tp_sid": random.randint(1, 0xFFFF),
        "pppoe_sid": random.randint(1, 0xFFFE),
        # LISP
        "lisp_iid": random.randint(1, 0xFFFFFF), "lisp_lsb": random.randint(1, 255),
        # GENEVE
        "geneve_vni": random.randint(1, 0xFFFFFF), "geneve_opt_type": random.randint(0, 0x7F),
        # TRILL
        "trill_egress": nick_egress, "trill_ingress": nick_ingress,
        "trill_hops": random.randint(16, 63),
        # VXLAN
        "vxlan_vni": random.randint(1, 0xFFFFFF),
        # GRE: random key, sequence number counts up from a random start
        "gre_key": random.getrandbits(32), "gre_seq": random.randint(0, 0xFFFFFF),
        # GTP-U
        "gtp_teid": random.randint(1, 0xFFFFFFFF),
    }


# --------------------------------------------------------------------------
# protocol functions: (scapy_pkt, raw_bytes, ctx) -> new raw bytes
# --------------------------------------------------------------------------
def add_vlan(pkt, raw, ctx):
    if struct.unpack("!H", raw[12:14])[0] in VLAN_TPIDS:
        return raw
    tci = (ctx["vlan_pcp"] << 13) | ctx["vlan_id"]
    return raw[:12] + struct.pack("!HH", 0x8100, tci) + raw[12:]


def add_qinq(pkt, raw, ctx):
    """
    IEEE 802.1ad QinQ: S-tag (TPID 0x88A8) followed by a C-tag (TPID 0x8100), each with
    PCP(3) DEI(1)=0 VID(12). Works like a provider edge port:
      * untagged frame       -> S-tag + C-tag are added
      * 802.1Q tagged frame  -> only the S-tag is pushed; the existing tag becomes the C-tag
      * already S-tagged     -> copied through unchanged
    """
    tpid = struct.unpack("!H", raw[12:14])[0]
    if tpid in S_TAG_TPIDS:
        return raw
    s_tag = struct.pack("!HH", QINQ_S_TPID, (ctx["qinq_spcp"] << 13) | ctx["qinq_svid"])
    if tpid == 0x8100:
        return raw[:12] + s_tag + raw[12:]
    c_tag = struct.pack("!HH", 0x8100, (ctx["qinq_cpcp"] << 13) | ctx["qinq_cvid"])
    return raw[:12] + s_tag + c_tag + raw[12:]


def add_vntag(pkt, raw, ctx):
    """VN-Tag: ethertype 0x8926 + D(1) P(1) DVIF(14) L(1) R(1) Ver(2) SVIF(12)."""
    if struct.unpack("!H", raw[12:14])[0] == 0x8926:
        return raw
    d, p, looped, rsvd, ver = 0, 0, 0, 0, 0
    tag = ((d << 31) | (p << 30) | (ctx["vn_dvif"] << 16) | (looped << 15) |
           (rsvd << 14) | (ver << 12) | ctx["vn_svif"])
    return raw[:12] + struct.pack("!HI", 0x8926, tag) + raw[12:]


def add_fabricpath(pkt, raw, ctx):
    """16-byte header: outer DA(6) outer SA(6) 0x8903 FTAG(10)/TTL(6), then the original frame."""
    if struct.unpack("!H", raw[12:14])[0] == 0x8903:
        return raw
    hdr = (ctx["fp_dst"] + ctx["fp_src"] +
           struct.pack("!HH", 0x8903, (ctx["fp_ftag"] << 6) | ctx["fp_ttl"]))
    return hdr + raw


def add_nvgre(pkt, raw, ctx):
    """GRE with K bit, protocol 0x6558 (Transparent Ethernet Bridging), key = VSID(24)|FlowID(8)."""
    if pkt.haslayer(GRE) and pkt[GRE].proto == 0x6558:
        return raw
    key = (ctx["nvgre_vsid"] << 8) | (flow_hash(raw) & 0xFF)
    gre = struct.pack("!HHI", 0x2000, 0x6558, key)
    return ip_encap(ctx, 47, gre + strip_vlan(raw))


def add_l2tp(pkt, raw, ctx):
    """L2TPv2 data message (T=0, L=1, Ver=2) carrying PPP (FF 03 + protocol + IP packet)."""
    if has_udp_port(pkt, (1701,)):
        return raw
    l3 = get_l3(raw)
    if l3 is None:
        return raw
    _, et, ip_pkt = l3
    ppp = b"\xff\x03" + struct.pack("!H", 0x0021 if et == 0x0800 else 0x0057) + ip_pkt
    l2tp = struct.pack("!HHHH", 0x4002, 8 + len(ppp), ctx["l2tp_tid"], ctx["l2tp_sid"]) + ppp
    return udp_encap(ctx, 1701, 1701, l2tp)


def add_ppp(pkt, raw, ctx):
    """PPPoE session stage (ethertype 0x8864) with a PPP protocol field and the IP packet."""
    l3 = get_l3(raw)
    if l3 is None:
        return raw
    l2_len, et, ip_pkt = l3
    if et in (0x8863, 0x8864):
        return raw
    ppp = struct.pack("!H", 0x0021 if et == 0x0800 else 0x0057) + ip_pkt
    pppoe = struct.pack("!BBHH", 0x11, 0x00, ctx["pppoe_sid"], len(ppp))   # ver/type, code=session data
    return raw[:l2_len - 2] + struct.pack("!H", 0x8864) + pppoe + ppp


def add_lisp(pkt, raw, ctx):
    """LISP header: N, L, I flags | Nonce(24) | Instance ID(24) | LSBs(8), UDP dport 4341."""
    if has_udp_port(pkt, (4341, 4342)):
        return raw
    l3 = get_l3(raw)
    if l3 is None:
        return raw
    _, _, ip_pkt = l3
    flags = 0x80 | 0x40 | 0x08
    hdr = struct.pack("!II", (flags << 24) | random.getrandbits(24),
                      (ctx["lisp_iid"] << 8) | ctx["lisp_lsb"])
    return udp_encap(ctx, entropy_port(raw), 4341, hdr + ip_pkt)


def add_geneve(pkt, raw, ctx):
    """GENEVE: Ver=0, one 8-byte option (experimental class), protocol 0x6558, 24-bit VNI."""
    if has_udp_port(pkt, (6081,)):
        return raw
    option = struct.pack("!HBB", 0xFFFF, ctx["geneve_opt_type"], 1) + os.urandom(4)
    hdr = struct.pack("!BBHI", len(option) // 4, 0x00, 0x6558, ctx["geneve_vni"] << 8)
    return udp_encap(ctx, entropy_port(raw), 6081, hdr + option + raw)


def add_trill(pkt, raw, ctx):
    """
    Outer Ethernet (0x22F3) + 6-byte TRILL header + inner frame. The inner frame
    carries an 802.1Q tag. Multicast inner DA -> multi-destination (M=1) to All-RBridges.
    """
    if struct.unpack("!H", raw[12:14])[0] == 0x22F3:
        return raw
    inner = add_vlan(pkt, raw, ctx)
    multi = raw[0] & 0x01
    outer_dst = bytes.fromhex("0180c2000040") if multi else bytes.fromhex(ctx["mac_dst"].replace(":", ""))
    outer_src = bytes.fromhex(ctx["mac_src"].replace(":", ""))
    # V(2)=0 R(2)=0 M(1) OpLength(5)=0 HopCount(6)
    first = (multi << 11) | ctx["trill_hops"]
    trill = struct.pack("!HHH", first, ctx["trill_egress"], ctx["trill_ingress"])
    return outer_dst + outer_src + struct.pack("!H", 0x22F3) + trill + inner


def add_vxlan(pkt, raw, ctx):
    """
    VXLAN (RFC 7348): UDP dport 4789, source port from the dynamic range, UDP checksum
    0 (SHOULD be zero). Header = flags 0x08 (I bit, VNI valid) + 24 reserved bits,
    then VNI (24) + 8 reserved bits. Followed by the original Ethernet frame.
    """
    if has_udp_port(pkt, (4789,)):
        return raw
    hdr = struct.pack("!II", 0x08000000, ctx["vxlan_vni"] << 8)
    return udp_encap(ctx, entropy_port(raw), 4789, hdr + strip_vlan(raw), chksum=0)


def add_gre(pkt, raw, ctx):
    """
    GRE (RFC 2784 + RFC 2890) carrying the original IP packet: flags 0x3000 (K and S
    set, version 0), protocol type = 0x0800 / 0x86DD, then a random 32-bit Key and a
    Sequence Number that increases by one for every encapsulated packet.
    """
    if pkt.haslayer(GRE):
        return raw
    l3 = get_l3(raw)
    if l3 is None:
        return raw
    _, et, ip_pkt = l3
    seq = ctx["gre_seq"]
    ctx["gre_seq"] = (seq + 1) & 0xFFFFFFFF
    hdr = struct.pack("!HHII", 0x3000, et, ctx["gre_key"], seq)
    return ip_encap(ctx, 47, hdr + ip_pkt)


def add_gtp(pkt, raw, ctx):
    """
    GTPv1-U G-PDU (3GPP TS 29.281): UDP 2152 -> 2152. Header = flags 0x30 (version 1,
    PT=1, no E/S/PN), message type 0xFF, length (bytes after the first 8), TEID.
    The T-PDU is the original IP packet.
    """
    if has_udp_port(pkt, (2152,)):
        return raw
    l3 = get_l3(raw)
    if l3 is None:
        return raw
    _, _, ip_pkt = l3
    hdr = struct.pack("!BBHI", 0x30, 0xFF, len(ip_pkt), ctx["gtp_teid"])
    return udp_encap(ctx, 2152, 2152, hdr + ip_pkt)


PROTOCOLS = {
    "vlan": add_vlan,
    "qinq": add_qinq,
    "dot1ad": add_qinq,
    "none" : add_none,
    "vntag": add_vntag,
    "fabricpath": add_fabricpath,
    "nvgre": add_nvgre,
    "l2tp": add_l2tp,
    "ppp": add_ppp,
    "pppoe": add_ppp,
    "lisp": add_lisp,
    "geneve": add_geneve,
    "trill": add_trill,
    "vxlan": add_vxlan,
    "gre": add_gre,
    "gtp": add_gtp,
    "gtpu": add_gtp,
}


# --------------------------------------------------------------------------
# replay mode: random traffic of one protocol, sent on an interface at a given speed
# --------------------------------------------------------------------------
REPLAY_POOL_SIZE = env("POOL_SIZE", 1024, int)              # pre-built random datagrams per sender process
REPLAY_REFRESH_EVERY = env("POOL_REFRESH_EVERY", 1024, int)  # replace one pool entry every N groups
REPLAY_MIN_FRAME = env("MIN_FRAME", 60, int)                 # runt frames are padded to this size (no FCS)
REPLAY_FPS_PER_WORKER = env("FPS_PER_WORKER", 90000, int)    # frames/s one worker is assumed to manage
REPLAY_DST_MAC = env("DST_MAC", "02:00:00:00:00:02", "mac")  # destination MAC of generated traffic
REPLAY_DEFAULT_MTU = env("DEFAULT_MTU", 1500, int)           # IP MTU when mtu=N is not given
STATS_INTERVAL = env("STATS_INTERVAL", 0.2, float)           # s between worker stats updates / live-config checks
SEND_RETRY_SLEEP = env("SEND_RETRY_SLEEP", 0.0001, float)    # s to wait when a TX queue is full
WIRE_OVERHEAD = env("WIRE_OVERHEAD", 24, int)                # FCS 4 + preamble 8 + IFG 12, for the "wire" option
FRAGMENT_WORDS = ("fragmented", "fragment", "frag")
IPV4_HEADER = struct.Struct("!BBHHHBBHII")
GROUP_MASK = (1 << 48) - 1
GROUP_MULTIPLIER = 0x9E3779B97F4B    # odd: n -> n * GROUP_MULTIPLIER mod 2^48 never repeats


def rand_mac_bytes():
    return bytes.fromhex(rand_mac().replace(":", ""))


def words_sum(data):
    """16-bit ones' complement sum of the words in data (folded, not inverted)."""
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def pseudo_header(src, dst, proto, length):
    if len(src) == 4:
        return src + dst + struct.pack("!BBH", 0, proto, length)
    return src + dst + struct.pack("!I3xB", length, proto)


def random_l4(length, src, dst):
    """Random UDP / TCP / ICMP segment of exactly `length` bytes with a valid checksum."""
    r = random.random()
    proto = 17 if r < 0.6 else (6 if r < 0.9 else (1 if len(src) == 4 else 17))
    if proto == 17:
        seg = bytearray(struct.pack("!HHHH", random.randint(1024, 65535),
                                    random.choice((53, 80, 123, 443, 5060, 8080)), length, 0))
        seg += random.randbytes(length - 8)
        seg[6:8] = struct.pack("!H", internet_checksum(pseudo_header(src, dst, 17, length) + bytes(seg)) or 0xFFFF)
    elif proto == 6:
        seg = bytearray(struct.pack("!HHIIBBHHH", random.randint(1024, 65535),
                                    random.choice((80, 443, 8080, 3306)), random.getrandbits(32),
                                    random.getrandbits(32), 5 << 4, random.choice((0x10, 0x18)),
                                    random.getrandbits(16), 0, 0))
        seg += random.randbytes(length - 20)
        seg[16:18] = struct.pack("!H", internet_checksum(pseudo_header(src, dst, 6, length) + bytes(seg)))
    else:
        seg = bytearray(struct.pack("!BBHHH", 8, 0, 0, random.getrandbits(16), random.getrandbits(16)))
        seg += random.randbytes(length - 8)
        seg[2:4] = struct.pack("!H", internet_checksum(bytes(seg)))
    return proto, bytes(seg)


def random_ip_packet(length, allow_v6):
    """Random IPv4 packet (IPv6 about 10% of the time if allowed) of exactly `length` bytes."""
    if allow_v6 and random.random() < 0.1:
        src = b"\x20\x01\x0d\xb8" + random.randbytes(12)
        dst = b"\x20\x01\x0d\xb8" + random.randbytes(12)
        proto, seg = random_l4(length - 40, src, dst)
        return struct.pack("!IHBB", 0x60000000 | random.getrandbits(20), len(seg), proto,
                           random.randint(32, 128)) + src + dst + seg
    src, dst = socket.inet_aton(rand_ip()), socket.inet_aton(rand_ip())
    proto, seg = random_l4(length - 20, src, dst)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, random.choice((0, 0, 0, 0x28, 0xB8)), 20 + len(seg),
                      random.getrandbits(16), 0x4000, random.randint(32, 128), proto, 0, src, dst)
    return hdr[:10] + struct.pack("!H", internet_checksum(hdr)) + hdr[12:] + seg


def random_frame(length, dst_mac, src_mac, allow_v6):
    ip = random_ip_packet(length, allow_v6)
    return dst_mac + src_mac + (b"\x86\xdd" if ip[0] >> 4 == 6 else b"\x08\x00") + ip


def split_datagram(payload, fragment, max_payload):
    """[(offset, chunk, more_fragments)]; non-last chunks are multiples of 8 bytes (RFC 791)."""
    if not fragment:
        return [(0, payload, False)]
    size = max_payload // 8 * 8
    return [(pos, payload[pos:pos + size], pos + size < len(payload)) for pos in range(0, len(payload), size)]


def frag_flags(pos, more, fragment):
    """IPv4 flags + fragment offset: MF and offset when fragmenting, DF otherwise."""
    return ((0x2000 if more else 0) | (pos >> 3)) if fragment else 0x4000


def finish_entry(pieces, fix):
    """pieces = [(head, flags_frag, ip_total_len, proto, chunk)] -> (fragments, frame_bytes, fix).
    Everything that does not depend on the group (IP ID / src / dst) is computed here once."""
    frags, total = [], 0
    for head, ff, tl, proto, chunk in pieces:
        pad = max(0, REPLAY_MIN_FRAME - len(head) - tl)           # pad is not part of the IP length
        frags.append((head, ff, tl, 0x4500 + tl + ff + ((64 << 8) | proto), proto, chunk + bytes(pad)))
        total += len(head) + tl + pad
    return tuple(frags), total, fix


# Layer stacks: a list of protocols, OUTERMOST FIRST, e.g. ["vlan", "vxlan"] = a VLAN tag on the
# outer frame of VXLAN traffic. Written "vlan+vxlan" on the command line.
LAYER_ALIASES = {"dot1ad": "qinq", "pppoe": "ppp", "gtpu": "gtp"}
MAX_LAYERS = env("MAX_LAYERS", 6, int)
TUNNEL_BUDGET = env("TUNNEL_BUDGET", 90, int)        # bytes reserved per IP tunnel when sizing whole datagrams
L2_LAYER_BUDGET = env("L2_LAYER_BUDGET", 30, int)    # bytes reserved per L2 layer inside a tunnel


def parse_layers(spec):
    """'vlan+vxlan' / ['vlan', 'vxlan'] -> canonical list, outermost first. Raises ValueError."""
    items = spec.split("+") if isinstance(spec, str) else list(spec)
    layers = []
    for item in items:
        key = str(item).strip().lower().replace("-", "").replace("_", "")
        key = LAYER_ALIASES.get(key, key)
        if key not in PROTOCOLS:
            raise ValueError("unknown protocol '%s' (choose from: %s)" % (item, ", ".join(PROTOCOLS)))
        layers.append(key)
    if not layers:
        raise ValueError("no protocol given")
    if "none" in layers:
        if len(layers) > 1:
            raise ValueError("'none' cannot be combined with other layers")
        return layers
    if len(set(layers)) != len(layers):
        raise ValueError("a layer can be used only once per stack: %s" % "+".join(layers))
    if len(layers) > MAX_LAYERS:
        raise ValueError("at most %d layers" % MAX_LAYERS)
    return layers


def stack_split(layers):
    """-> (inner, outer) in the order they are applied (innermost first). inner ends with the
    outermost IP tunnel, whose IPv4 header is the one that gets fragmented; outer are the L2
    layers outside it, added to every fragment. inner is empty for a stack of L2 layers only."""
    order = list(reversed(layers))
    last_ip = max((i for i, name in enumerate(order) if name not in L2_ONLY), default=-1)
    return order[:last_ip + 1], order[last_ip + 1:]


def is_layer_spec(text):
    try:
        parse_layers(text)
        return True
    except ValueError:
        return False


def stack_label(layers):
    return "+".join(layers)


def stack_entry(cfg, ctxs, length, mtu):
    """One datagram through the whole layer stack -> entry, or None if the size does not fit."""
    inner, outer = stack_split(cfg["layers"])
    fragment = cfg["fragment"]
    if inner:
        frame = random_frame(length, rand_mac_bytes(), rand_mac_bytes(), True)
        for name in inner:
            frame = PROTOCOLS[name](Ether(frame), frame, ctxs[name])
        if frame[12:14] != b"\x08\x00" or frame[14] != 0x45:
            raise RuntimeError("%s did not return an Ethernet / IPv4 frame" % inner[-1])
        proto = frame[23]
        payload = frame[34:14 + struct.unpack("!H", frame[16:18])[0]]
        if (len(payload) > mtu - 20) != fragment:
            return None
        fix = (6, words_sum(frame[26:34])) if proto == 17 and payload[6:8] != b"\0\0" else None
        link, src_dst = frame[:14], frame[26:34]
    else:
        ip_pkt = random_ip_packet(length, False)
        proto, src_dst, payload = ip_pkt[9], ip_pkt[12:20], ip_pkt[20:]
        fix = (6 if proto == 17 else 16, words_sum(src_dst)) if proto in (6, 17) else None
        link = cfg["dmac"] + cfg["smac"] + b"\x08\x00"
    src, dst = struct.unpack("!II", src_dst)
    pieces = []
    for pos, chunk, more in split_datagram(payload, fragment, mtu - 20):
        ff, tl = frag_flags(pos, more, fragment), 20 + len(chunk)
        ip = IPV4_HEADER.pack(0x45, 0, tl, 0, ff, 64, proto, 0, src, dst) + chunk
        frame = link + ip
        for name in outer:                       # L2 layers outside the fragmented IP: on every fragment
            frame = PROTOCOLS[name](Ether(frame), frame, ctxs[name])
        if not frame.endswith(ip):
            raise RuntimeError("%s does not keep the IPv4 packet at the end of the frame" % name)
        pieces.append((frame[:len(frame) - tl], ff, tl, proto, chunk))
    return finish_entry(pieces, fix)


def make_entry(cfg):
    """One random, pre-built datagram. Its fields are fresh random values (own make_context() per
    layer), and nothing in it depends on the group's IP ID / src / dst, which are patched when sending."""
    layers, fragment = cfg["layers"], cfg["fragment"]
    inner, outer = stack_split(layers)
    ctxs = {}
    for name in layers:
        ctxs[name] = make_context(fragment)
    for name in ([inner[-1]] if inner else []) + outer:     # layers that build the on-wire Ethernet header
        ctxs[name]["mac_src"], ctxs[name]["mac_dst"] = cfg["mac_src"], cfg["mac_dst"]
    mtu = cfg["mtu"] - (8 if "ppp" in outer or (not inner and "ppp" in layers) else 0)   # PPPoE + PPP
    tunnels = len([n for n in inner if n not in L2_ONLY])
    reserve = TUNNEL_BUDGET * tunnels + L2_LAYER_BUDGET * (len(inner) - tunnels)
    for _ in range(100):
        if fragment:
            length = random.randint(mtu + 1, 3 * mtu) if not inner else random.randint(mtu - 100, 3 * mtu)
        else:
            top = max(64, mtu - reserve)                       # leave room for the tunnel headers
            length = random.randint(64, min(300, top)) if random.random() < 0.4 else random.randint(min(300, top), top)
        entry = stack_entry(cfg, ctxs, max(length, 64), mtu)
        if entry:
            return entry
    raise RuntimeError("could not size a %s datagram for mtu %d" % (stack_label(layers), cfg["mtu"]))


def group_ids(n):
    """Group number -> (IP ID, src, dst). The map is a bijection on 48 bits, so no
    (src, dst, ID) tuple is ever used twice, which random IDs could not guarantee."""
    x = (n * GROUP_MULTIPLIER) & GROUP_MASK
    return x & 0xFFFF, 0x0A000000 | ((x >> 16) & 0xFFFFFF), 0xAC100000 | (x >> 40)


def group_frames(entry, n):
    """Frames of fragment group number n: IPv4 ID / src / dst / checksum patched in, and the
    UDP / TCP checksum in the first fragment corrected for the new addresses (RFC 1624)."""
    frags, _, fix = entry
    ident, src, dst = group_ids(n)
    addr_sum = (src >> 16) + (src & 0xFFFF) + (dst >> 16) + (dst & 0xFFFF)
    out = []
    for i, (head, ff, tl, partial, proto, payload) in enumerate(frags):
        if fix and i == 0:
            off, old = fix
            s = (~((payload[off] << 8) | payload[off + 1]) & 0xFFFF) + (~old & 0xFFFF) + addr_sum
            s = (s & 0xFFFF) + (s >> 16)
            s = (s & 0xFFFF) + (s >> 16)
            payload = payload[:off] + struct.pack("!H", ~s & 0xFFFF or 0xFFFF) + payload[off + 2:]
        s = partial + ident + addr_sum
        s = (s & 0xFFFF) + (s >> 16)
        s = (s & 0xFFFF) + (s >> 16)
        out.append(head + IPV4_HEADER.pack(0x45, 0, tl, ident, ff, 64, proto, ~s & 0xFFFF, src, dst) + payload)
    return out


POOL_START = env("POOL_START", 32, int)              # entries built up front per pool; the rest while sending
POOL_GROW_EVERY = env("POOL_GROW_EVERY", 8, int)     # consider growing an unfilled pool every N groups ...
POOL_GROW_BUDGET = env("POOL_GROW_BUDGET", 0.1, float)   # ... while growing used less than this share of the time


class TrafficSource:
    """Random datagrams for the generator modes, with cfg["frag_share"] (0..1) of them fragmented.

    Two pools of pre-built entries, plain and fragmented; every group draws from the
    fragmented pool with probability frag_share, so even a small share like 2 % gets the
    full variety of a pool. With grow=True (senders) pools start small (POOL_START) and
    grow while sending, using at most POOL_GROW_BUDGET of the time, so a new source - at
    start or after a live change - is ready in a few ms and the rate holds while the
    variety fills in. grow=False builds the full pools up front (pcap generation).
    Entries are slowly replaced so field values keep changing."""

    def __init__(self, cfg, grow=True):
        share = cfg["frag_share"]
        self.share = share
        self.cfgs = (dict(cfg, fragment=False), dict(cfg, fragment=True))
        nfrag = 0 if share <= 0 else max(64, int(round(REPLAY_POOL_SIZE * share)))
        nplain = 0 if share >= 1 else max(64, REPLAY_POOL_SIZE - nfrag)
        self.sizes = (nplain, nfrag)
        start = POOL_START if grow else REPLAY_POOL_SIZE
        self.pools = ([make_entry(self.cfgs[0]) for _ in range(min(nplain, start))],
                      [make_entry(self.cfgs[1]) for _ in range(min(nfrag, start))])
        self.count = 0
        self.t_start = time.perf_counter()
        self.grow_time = 0.0
        self.growing = any(len(self.pools[i]) < self.sizes[i] for i in (0, 1))

    def next(self):
        """-> (entry, fragmented)"""
        frag = 0 < self.share and (self.share >= 1 or random.random() < self.share)
        pool = self.pools[frag]
        self.count += 1
        if self.growing and not self.count % POOL_GROW_EVERY:
            t = time.perf_counter()
            if self.grow_time < POOL_GROW_BUDGET * (t - self.t_start):
                i = min((j for j in (0, 1) if len(self.pools[j]) < self.sizes[j]),
                        key=lambda j: len(self.pools[j]) / self.sizes[j])        # least filled pool
                self.pools[i].append(make_entry(self.cfgs[i]))
                self.grow_time += time.perf_counter() - t
                self.growing = any(len(self.pools[j]) < self.sizes[j] for j in (0, 1))
        if not self.count % REPLAY_REFRESH_EVERY:
            pool[random.randrange(len(pool))] = make_entry(self.cfgs[frag])
        return pool[random.randrange(len(pool))], frag


class LiveConfig:
    """Traffic settings shared with the worker processes, changeable while they run.

    A seqlock over shared memory: the writer makes the version odd, writes the JSON,
    makes it even again; a reader keeps a copy only if it saw the same even version
    before and after reading. Workers poll it with every stats update (5x a second)."""
    SIZE = 1 << 16

    def __init__(self, ctx):
        self.version = ctx.RawValue("Q", 0)
        self.blob = ctx.RawArray("c", self.SIZE)

    def publish(self, settings):
        import json
        data = json.dumps(settings).encode()
        if len(data) + 4 > self.SIZE:
            raise ValueError("settings too large")
        self.version.value += 1
        self.blob[:4 + len(data)] = struct.pack("<I", len(data)) + data
        self.version.value += 1
        return self.version.value

    def read(self, seen):
        """-> (version, settings) if there is a newer consistent version than seen, else None."""
        import json
        v1 = self.version.value
        if v1 == seen or v1 & 1:
            return None
        size = struct.unpack("<I", self.blob[:4])[0]
        data = self.blob[4:4 + size]
        if self.version.value != v1:
            return None
        return v1, json.loads(data)


LIVE_KEYS = ("layers", "frag_share", "mtu", "rate", "overhead")   # what a running worker can change


def parse_share(text):
    """'5' / '5%' / '0.5' -> 0.05 / 0.05 / 0.005 (always a percentage). Raises ValueError."""
    value = float(text.rstrip("%"))
    if not 0 <= value <= 100:
        raise ValueError("fragment share must be 0..100 %")
    return value / 100.0


def open_raw_socket(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    s.bind((iface, 0))
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 22)
    except OSError:
        pass
    try:
        s.setsockopt(263, 20, 1)          # SOL_PACKET, PACKET_QDISC_BYPASS
    except OSError:
        pass
    return s


SEND_RETRY_ERRNOS = (errno.ENOBUFS, errno.EAGAIN, errno.EINTR)


def target_label(target):
    kind, value = target
    return "napatech port %d" % value if kind == "nt" else value


def open_sender(cfg, idx, stop):
    """Open every target in cfg["targets"] ([("nt", port) | ("if", iface)], primary first).
    -> (send(frame) -> number of targets that failed, close()). The same frame goes to all
    targets in order; a full TX queue is waited out per target, so no target skips a frame."""
    opened = []
    try:
        for target in cfg["targets"]:
            kind, value = target
            if kind == "nt":
                s, c = napatech_sender(value, "packet-mod-%d-%d" % (os.getpid(), idx))
            else:
                sock = open_raw_socket(value)
                s, c = sock.send, sock.close
            opened.append((target_label(target), s, c))
    except OSError:
        for _, _, c in opened:
            c()
        raise
    warned = set()
    sleep = time.sleep

    def send(frame):
        errs = 0
        for label, s, _ in opened:
            while True:
                try:
                    s(frame)
                    break
                except OSError as e:
                    if e.errno in SEND_RETRY_ERRNOS and not stop.is_set():
                        sleep(SEND_RETRY_SLEEP)  # tx queue full: wait for the NIC
                        continue
                    errs += 1
                    if label not in warned:
                        warned.add(label)
                        print("worker %d: send to %s failed: %s (frame of %d bytes)" % (idx, label, e, len(frame)),
                              file=sys.stderr)
                    break
        return errs

    def close():
        for _, _, c in opened:
            c()

    return send, close


STATS_SLOTS = 7       # per worker: frames, bytes, groups, errors, active us, fragmented groups, live version


def replay_worker(idx, nworkers, cfg, stats, stop, live=None):
    """Send striped group numbers idx, idx + nworkers, ... paced to this worker's share of the speed.
    With live (a LiveConfig), settings in LIVE_KEYS are picked up while running."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    random.seed(os.urandom(16))                  # forked workers must not share one random sequence
    cfg = dict(cfg)
    applied = 0
    if live:
        got = live.read(0)
        if got:
            applied = got[0]
            cfg.update(got[1])
    source = TrafficSource(cfg)
    try:
        send, close = open_sender(cfg, idx, stop)
    except OSError as e:
        print("worker %d: cannot open sender: %s" % (idx, e), file=sys.stderr)
        return
    rate, overhead = cfg["rate"] / nworkers, cfg["overhead"]
    perf = time.perf_counter
    base = STATS_SLOTS * idx
    n = idx
    frames = nbytes = groups = errs = fgroups = 0
    bits = 0.0
    t0 = t_begin = perf()
    deadline = t0 + cfg["duration"] if cfg["duration"] else None
    next_pub = t0 + STATS_INTERVAL
    while True:
        entry, frag = source.next()
        fl = group_frames(entry, n)
        for f in fl:
            errs += send(f)
        n += nworkers                            # group numbers keep counting across live changes
        groups += 1
        fgroups += frag
        frames += len(fl)
        nbytes += entry[1]
        bits += (entry[1] + overhead * len(fl)) * 8

        due = t0 + bits / rate
        now = perf()
        if due > now:
            if due - now > 0.0006:
                time.sleep(due - now - 0.0004)
            while perf() < due:
                pass
            now = perf()
        elif now - due > 0.1:
            t0 += now - due - 0.02               # fell far behind: drop the debt, no catch-up burst
        if now >= next_pub:
            stats[base:base + STATS_SLOTS] = (frames, nbytes, groups, errs, int((now - t_begin) * 1e6), fgroups,
                                              applied)
            next_pub = now + STATS_INTERVAL
            if stop.is_set() or (deadline and now >= deadline):
                break
            got = live.read(applied) if live else None
            if got:
                applied, new = got
                rebuild = any(new.get(k, cfg[k]) != cfg[k] for k in ("layers", "frag_share", "mtu"))
                cfg.update((k, new[k]) for k in LIVE_KEYS if k in new)
                cfg["fragment"] = cfg["frag_share"] > 0
                if rebuild:
                    source = TrafficSource(cfg)
                rate, overhead = cfg["rate"] / nworkers, cfg["overhead"]
                t0, bits = perf(), 0.0           # pace the new settings from now on
    close()
    stats[base:base + STATS_SLOTS] = (frames, nbytes, groups, errs, int((perf() - t_begin) * 1e6), fgroups, applied)


def parse_rate(text):
    """'400M' / '4G' / '2.5g' / '10000000' -> bits per second."""
    text = text.strip().lower()
    for suffix in ("bps", "b"):
        if text.endswith(suffix):
            text = text[:-len(suffix)]
            break
    mult = 1
    if text and text[-1] in "kmg":
        mult = {"k": 1e3, "m": 1e6, "g": 1e9}[text[-1]]
        text = text[:-1]
    return float(text) * mult


def parse_generator_args(name, speed, opts, extra=()):
    """PROTOCOL SPEED [fragment[=N%]] [wire] [duration=S] [mtu=N] [workers=N] [mirror=TARGET ...]
    -> (cfg, leftover options). Options whose word (before '=') is in extra are handed back
    for the caller. mirror targets are returned unchecked in cfg["mirrors"]. Raises ValueError."""
    layers = parse_layers(name)
    try:
        rate = parse_rate(speed)
    except ValueError:
        rate = 0
    if rate <= 0:
        raise ValueError("bad speed '%s' (examples: 400M, 4G, 2.5G)" % speed)
    cfg = {"layers": layers, "name": stack_label(layers), "frag_share": 0.0, "mtu": REPLAY_DEFAULT_MTU, "rate": rate, "overhead": 0,
           "duration": 0.0, "workers": 0, "mirrors": []}
    rest = []
    for opt in opts:
        o = opt.lower()
        word, _, val = o.partition("=")
        try:
            if word in FRAGMENT_WORDS:
                cfg["frag_share"] = parse_share(val) if val else 1.0
            elif o == "wire":
                cfg["overhead"] = WIRE_OVERHEAD
            elif word == "duration":
                cfg["duration"] = float(val)
            elif word == "mtu":
                cfg["mtu"] = int(val)
            elif word == "workers":
                cfg["workers"] = int(val)
            elif word == "mirror" and val:
                cfg["mirrors"].append(opt.partition("=")[2])     # interface names keep their case
            elif word in extra:
                rest.append(o)
            else:
                raise ValueError("unknown option '%s'" % opt)
        except ValueError as e:
            raise ValueError(str(e) if str(e).startswith(("unknown", "fragment")) else "bad option value '%s'" % opt)
    if not 576 <= cfg["mtu"] <= 16000:
        raise ValueError("mtu must be 576..16000")
    if cfg["duration"] < 0 or cfg["workers"] < 0:
        raise ValueError("duration and workers must be >= 0")
    cfg["fragment"] = cfg["frag_share"] > 0
    return cfg, rest


def parse_target(text):
    """'nt:1' / 'napatech:1' -> ("nt", 1); 'eth1' -> ("if", "eth1"). Raises ValueError if unknown."""
    kind, sep, port = text.partition(":")
    if sep and kind.lower() in NAPATECH_WORDS:
        if not port.isdigit():
            raise ValueError("bad Napatech target '%s' (example: nt:1)" % text)
        return "nt", int(port)
    if not os.path.isdir("/sys/class/net/" + text):
        raise ValueError("mirror target '%s' is neither nt:PORT nor an interface (interfaces: %s)" %
                         (text, " ".join(sorted(os.listdir("/sys/class/net")))))
    return "if", text


def check_targets(targets, rate=0):
    """Check that every target can be opened (raw socket / Napatech TX stream) -> error text or None."""
    for kind, value in targets:
        if kind == "nt":
            err = napatech_probe(value)
            if err:
                return "napatech port %d: %s" % (value, err)
            continue
        try:
            open_raw_socket(value).close()
        except PermissionError:
            return "raw sockets need root (CAP_NET_RAW)"
        except OSError as e:
            return "%s: %s" % (value, e)
        try:
            link = int(open("/sys/class/net/%s/speed" % value).read())
            if 0 < link * 1e6 < rate:
                print("warning: asked for %.2f Gbit/s but the link speed of %s is %.2f Gbit/s" %
                      (rate / 1e9, value, link / 1e3), file=sys.stderr)
        except (OSError, ValueError):
            pass
    return None


def set_macs(cfg, smac):
    cfg.update(smac=smac, dmac=bytes.fromhex(REPLAY_DST_MAC.replace(":", "")),
               mac_src=":".join("%02x" % b for b in smac), mac_dst=REPLAY_DST_MAC)


def describe(cfg):
    share = cfg["frag_share"]
    frag = ""
    if share > 0:
        frag = " + %s fragmentation%s" % ("outer-IP" if stack_split(cfg["layers"])[0] else "IP",
                                          "" if share >= 1 else " of %g%% of datagrams" % (share * 100))
    return "%s%s at %.3f Gbit/s (%s), mtu %d" % (
        stack_label(cfg["layers"]), frag, cfg["rate"] / 1e9, "wire rate" if cfg["overhead"] else "frame bytes", cfg["mtu"])


def run_replay_workers(cfg, max_workers=0):
    """Fork the senders, print live stats every second, stop on Ctrl-C / duration, print totals."""
    rate, overhead = cfg["rate"], cfg["overhead"]
    ncpu = os.cpu_count() or 1
    workers = cfg["workers"] or max(1, min(ncpu, math.ceil(rate / 8000 / REPLAY_FPS_PER_WORKER)))
    if max_workers and workers > max_workers:
        print("note: using %d workers (the most this target allows) instead of %d" % (max_workers, workers),
              file=sys.stderr)
        workers = max_workers
    labels = [target_label(t) for t in cfg["targets"]]
    print("%s%s: %s, %d worker(s) on %d cpu(s). Ctrl-C to stop." % (
        labels[0], "".join(" + mirror " + l for l in labels[1:]), describe(cfg), workers, ncpu))

    ctx = mp.get_context("fork")
    stats = ctx.RawArray("Q", STATS_SLOTS * workers)
    stop = ctx.Event()
    procs = [ctx.Process(target=replay_worker, args=(i, workers, cfg, stats, stop)) for i in range(workers)]
    for p in procs:
        p.start()

    def totals():
        s = list(stats)
        return [sum(s[j::STATS_SLOTS]) for j in range(STATS_SLOTS)]

    t_start = time.monotonic()
    last_t, last = t_start, totals()
    try:
        while any(p.is_alive() for p in procs):
            time.sleep(1.0)
            now, cur = time.monotonic(), totals()
            if cur[0] != last[0]:
                dt = now - last_t
                print("[%4.0fs] %6.3f Gbit/s  %9s frames/s  %8s groups/s  (total %s groups)" % (
                    now - t_start, (cur[1] - last[1]) * 8 / dt / 1e9, format((cur[0] - last[0]) / dt, ",.0f"),
                    format((cur[2] - last[2]) / dt, ",.0f"), format(cur[2], ",")), flush=True)
            last_t, last = now, cur
    except KeyboardInterrupt:
        pass
    stop.set()
    for p in procs:
        p.join()
    frames, nbytes, groups, errs, _, fgroups, _ = totals()
    if not frames:
        print("nothing was sent", file=sys.stderr)
        return 1
    elapsed = max(list(stats)[4::STATS_SLOTS]) / 1e6 or (time.monotonic() - t_start)   # time spent sending
    achieved = (nbytes + overhead * frames) * 8 / elapsed
    print("done: %s frames, %s groups (%s fragmented = %.2f%%), %.3f GB in %.1fs = %.3f Gbit/s (target %.3f)%s%s" % (
        format(frames, ","), format(groups, ","), format(fgroups, ","), 100.0 * fgroups / groups, nbytes / 1e9,
        elapsed, achieved / 1e9, rate / 1e9, " per target" if len(labels) > 1 else "",
        ", %d send errors" % errs if errs else ""))
    if achieved < 0.97 * rate:
        print("warning: target speed not sustained - use more cpus / workers=N or a lower speed", file=sys.stderr)
    return 0


def replay_main(args):
    """args = IFACE PROTOCOL SPEED [fragment[=N%]] [wire] [duration=S] [mtu=N] [workers=N] [mirror=TARGET]"""
    iface = args[0]
    if (not os.path.isdir("/sys/class/net/" + iface)
            and is_layer_spec(iface)):
        print("missing interface: packet-mod.py IFACE %s SPEED [fragment] ...  (interfaces: %s)\n"
              "for a Napatech port: packet-mod.py napatech %s PORT SPEED [fragment] ..." % (
                  iface, " ".join(sorted(os.listdir("/sys/class/net"))), iface), file=sys.stderr)
        return 2
    try:
        cfg, _ = parse_generator_args(args[1], args[2], args[3:])
        if not os.path.isdir("/sys/class/net/" + iface):
            raise ValueError("'%s' is neither a pcap file nor an interface (interfaces: %s)" %
                             (iface, " ".join(sorted(os.listdir("/sys/class/net")))))
        cfg["targets"] = [("if", iface)] + [parse_target(m) for m in cfg["mirrors"]]
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    err = check_targets(cfg["targets"], cfg["rate"])
    if err:
        print(err, file=sys.stderr)
        return 1
    set_macs(cfg, bytes.fromhex(open("/sys/class/net/%s/address" % iface).read().strip().replace(":", "")))
    return run_replay_workers(cfg, max_workers=NT_MAX_TX_STREAMS if any(
        k == "nt" for k, _ in cfg["targets"]) else 0)


# --------------------------------------------------------------------------
# napatech mode: send on a Napatech SmartNIC port
#   napatech FILE.pcap PORT ...   replay a pcap with ntpcap_replay (hardware pacing)
#   napatech PROTOCOL PORT SPEED  random traffic like replay mode, sent through libntapi
#   ... SPEED pcap                random traffic written to a pcap, looped with ntpcap_replay
# --------------------------------------------------------------------------
NAPATECH_WORDS = ("napatech", "nt")
NT_REPLAY_TOOL = "ntpcap_replay"
NT_LIBRARY = "libntapi.so"
NTAPI_VERSION = 2
NT_STATUS_TIMEOUT = 0x20000000          # "try again later" statuses of NT_NetTxAddPacket
NT_STATUS_TRYAGAIN = 0x20000001
NT_NETTX_NUMA_ADAPTER_HB = 0xFFFFFFFF   # TX host buffer from the adapter's NUMA node
NT_MAX_TX_STREAMS = env("NT_MAX_TX_STREAMS", 16, int)   # one TX host buffer per worker (ntservice.ini HostBuffersTx)
NT_SRC_MAC = env("SRC_MAC", "02:00:00:00:00:01", "mac")  # source MAC when the primary target has none (Napatech)
NT_PCAP_SIZE_MB = env("NT_PCAP_SIZE_MB", 512.0, float)   # default size of the generated pcap in 'pcap' mode
NT_TX_TIMEOUT_MS = env("NT_TX_TIMEOUT_MS", 100, int)     # NT_NetTxAddPacket wait for TX buffer space
NT_PROBE_TIMEOUT = env("NT_PROBE_TIMEOUT", 30.0, float)  # s to wait for a test open of a TX stream
NAPATECH_PATH = (os.environ["NAPATECH3_PATH"]           # Napatech's own variable, if set, beats the .env file
                 if os.environ.get("NAPATECH3_PATH") and "PMOD_NAPATECH_PATH" in ENV_FROM_FILE
                 else env("NAPATECH_PATH", os.environ.get("NAPATECH3_PATH") or "/opt/napatech3"))
TMP_DIR = env("TMP_DIR", "/dev/shm")                     # retimed / generated pcaps (RAM disk if present)
PCAP_MAGICS = {                                  # magic -> (struct byte order, ticks per second)
    b"\xd4\xc3\xb2\xa1": ("<", 1000000), b"\xa1\xb2\xc3\xd4": (">", 1000000),
    b"\x4d\x3c\xb2\xa1": ("<", 1000000000), b"\xa1\xb2\x3c\x4d": (">", 1000000000),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def napatech_file(*parts):
    """First existing $NAPATECH3_PATH/<parts> or /opt/napatech3/<parts>, else None."""
    for d in (NAPATECH_PATH, "/opt/napatech3"):
        if d and os.path.exists(os.path.join(d, *parts)):
            return os.path.join(d, *parts)
    return None


def napatech_tool():
    """Full path of ntpcap_replay: $NAPATECH3_PATH/bin, /opt/napatech3/bin, then $PATH."""
    import shutil
    path = napatech_file("bin", NT_REPLAY_TOOL)
    return path if path and os.access(path, os.X_OK) else shutil.which(NT_REPLAY_TOOL)


def napatech_sender(port, name):
    """Open a libntapi TX stream on PORT -> (send(frame), close()).

    The frame is passed without FCS; the adapter appends it. send() raises OSError(EAGAIN)
    when the TX host buffer is full, and OSError(EIO, <NTAPI message>) on other errors."""
    import ctypes
    import ctypes.util

    path = napatech_file("lib", NT_LIBRARY) or ctypes.util.find_library("ntapi")
    if not path:
        raise OSError(errno.ENOENT, "%s not found (install the Napatech 3GD software or set NAPATECH3_PATH)"
                      % NT_LIBRARY)
    lib = ctypes.CDLL(path)

    class Fragment(ctypes.Structure):            # NtNetTxFragment_t
        _fields_ = [("data", ctypes.c_char_p), ("size", ctypes.c_uint16)]

    lib.NT_Init.argtypes = [ctypes.c_uint32]
    lib.NT_ExplainError.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    lib.NT_NetTxOpen.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, ctypes.c_uint64,
                                 ctypes.c_uint32, ctypes.c_uint32]
    lib.NT_NetTxAddPacket.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(Fragment),
                                      ctypes.c_uint32, ctypes.c_int]
    lib.NT_NetTxClose.argtypes = [ctypes.c_void_p]

    def explain(status):
        buf = ctypes.create_string_buffer(128)
        lib.NT_ExplainError(status, buf, len(buf))
        return buf.value.decode(errors="replace")

    status = lib.NT_Init(NTAPI_VERSION)
    if status:
        raise OSError(errno.EIO, "NT_Init failed: %s (is ntservice running?)" % explain(status))
    handle = ctypes.c_void_p()
    status = lib.NT_NetTxOpen(ctypes.byref(handle), name.encode(), 1 << port, NT_NETTX_NUMA_ADAPTER_HB, 0)
    if status:
        lib.NT_Done()
        raise OSError(errno.EIO, "NT_NetTxOpen on port %d failed: %s" % (port, explain(status)))

    frag = Fragment()
    frag_ptr = ctypes.pointer(frag)
    add, h = lib.NT_NetTxAddPacket, handle.value

    def send(frame):
        frag.data = frame
        frag.size = len(frame)
        status = add(h, port, frag_ptr, 1, NT_TX_TIMEOUT_MS)   # wait a little for buffer space
        if status:
            if status in (NT_STATUS_TIMEOUT, NT_STATUS_TRYAGAIN):
                raise OSError(errno.EAGAIN, "TX host buffer full")
            raise OSError(errno.EIO, explain(status))

    def close():
        lib.NT_NetTxClose(h)                             # queued frames are still sent (CancelTxOnCloseMask)
        lib.NT_Done()

    return send, close


def napatech_probe(port):
    """Open and close a TX stream in a forked child (the parent must not NT_Init before forking
    the workers) -> None if it works, else the error text."""
    ctx = mp.get_context("fork")
    rd, wr = ctx.Pipe(duplex=False)

    def probe():
        try:
            napatech_sender(port, "packet-mod-probe-%d" % os.getpid())[1]()
            wr.send(None)
        except OSError as e:
            wr.send(e.strerror or str(e))

    p = ctx.Process(target=probe)
    p.start()
    p.join(NT_PROBE_TIMEOUT)
    if p.is_alive():
        p.kill()
        return "timed out opening the Napatech TX stream"
    return rd.recv() if rd.poll() else "probe process died (exit code %s)" % p.exitcode


def iter_pcap(path):
    """Yield (time in ns, frame bytes, original wire length) from a pcap or pcapng file."""
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic == PCAPNG_MAGIC:
            f.close()
            from scapy.utils import RawPcapNgReader
            with RawPcapNgReader(path) as rd:
                for data, meta in rd:
                    if getattr(meta, "linktype", 1) != 1:
                        raise ValueError("only Ethernet (link type 1) captures are supported")
                    ts = (meta.tshigh << 32) | meta.tslow
                    yield ts * 1000000000 // meta.tsresol, data, meta.wirelen
            return
        if magic not in PCAP_MAGICS:
            raise ValueError("not a pcap or pcapng file")
        order, ticks = PCAP_MAGICS[magic]
        hdr = f.read(20)
        if len(hdr) < 20 or struct.unpack(order + "HHiIII", hdr)[5] & 0x0FFFFFFF != 1:
            raise ValueError("only Ethernet (link type 1) captures are supported")
        rec = struct.Struct(order + "IIII")
        scale = 1000000000 // ticks
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, caplen, wirelen = rec.unpack(h)
            data = f.read(caplen)
            if len(data) < caplen:
                return                           # truncated last record
            yield sec * 1000000000 + frac * scale, data, wirelen


def write_timed_pcap(records, dst, mode, value, overhead):
    """Write records [(time ns, frame, wire length)] to dst as a nanosecond pcap with new
    timestamps -> (frames, bytes, span in ns, truncated).

    The adapter (TxTiming = RELATIVE) reproduces the time between consecutive
    timestamps, so the timestamps alone set the speed:
      rate      value bit/s: each frame ends (len + overhead) * 8 / value after the previous one
      pps       value packets per second
      multiply  original gaps divided by value
      top       1 ns apart, i.e. back-to-back at line rate
    Times are accumulated as floats and rounded per frame, so rounding never drifts."""
    frames = nbytes = truncated = 0
    t = 0.0
    first = None
    out_ns = 0
    with open(dst, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 1))
        rec = struct.Struct("<IIII")
        for ts, data, wirelen in records:
            if mode == "rate":
                t += (len(data) + overhead) * 8e9 / value
            elif mode == "pps":
                t += 1e9 / value
            elif mode == "multiply":
                if first is None:
                    first = ts
                t = (ts - first) / value
            else:
                t += 1.0
            out_ns = max(out_ns, int(round(t)))      # never let a timestamp go backwards
            sec, nsec = divmod(out_ns, 1000000000)
            f.write(rec.pack(sec, nsec, len(data), len(data)))
            f.write(data)
            frames += 1
            nbytes += len(data)
            truncated += wirelen > len(data)
    return frames, nbytes, out_ns, truncated


def write_retimed_pcap(src, dst, mode, value, overhead):
    """Copy the pcap / pcapng src to dst with timestamps for the requested speed (see write_timed_pcap)."""
    return write_timed_pcap(iter_pcap(src), dst, mode, value, overhead)


def write_retimed_pcap_records(records, dst, mode, value, overhead):
    """write_retimed_pcap for records already read (e.g. a cancellable iterator)."""
    return write_timed_pcap(records, dst, mode, value, overhead)


def generated_records(cfg, size_bytes, counts=None):
    """Random traffic from the replay-mode generator, as pcap records, until size_bytes of frames.
    Group numbers count up from 0, so every fragment group in the file has its own (src, dst, ID).
    counts (a dict), if given, gets "groups" and "fragmented"."""
    random.seed(os.urandom(16))
    source = TrafficSource(cfg, grow=False)
    n = total = nfrag = 0
    next_report = time.monotonic() + 2
    while total < size_bytes:
        entry, frag = source.next()
        for frame in group_frames(entry, n):
            yield 0, frame, len(frame)
        total += entry[1]
        n += 1
        nfrag += frag
        if not n % 1024 and time.monotonic() >= next_report:
            print("  generating: %.0f%%" % (100.0 * total / size_bytes), flush=True)
            next_report = time.monotonic() + 2
    if counts is not None:
        counts.update(groups=n, fragmented=nfrag)


def scratch_pcap(keep, keep_path):
    """-> (path, is_temporary). keep: keep_path(); else a temporary file in /dev/shm (RAM) if present."""
    import tempfile
    if keep:
        return keep_path(), False
    fd, path = tempfile.mkstemp(prefix="packet-mod-nt-", suffix=".pcap",
                                dir=TMP_DIR if os.path.isdir(TMP_DIR) else None)
    os.close(fd)
    return path, True


def replay_commands(path, targets, loops, nocache, top):
    """One replay process per target: ntpcap_replay for Napatech ports, tcpreplay for interfaces.
    Both follow the pcap timestamps, so every target gets the same traffic at the same rate."""
    import shutil
    cmds = []
    for kind, value in targets:
        if kind == "nt":
            tool = napatech_tool()
            if not tool:
                raise ValueError("%s not found: install the Napatech 3GD software (looked in $NAPATECH3_PATH/bin, "
                                 "/opt/napatech3/bin and $PATH)" % NT_REPLAY_TOOL)
            cmd = [tool, "-f", path, "-p", str(value), "-c", str(loops)] + (["-n"] if nocache else [])
        else:
            tool = shutil.which("tcpreplay")
            if not tool:
                raise ValueError("tcpreplay not found (needed to mirror to interface %s): apt install tcpreplay" % value)
            cmd = [tool, "-i", value, "--loop=%d" % loops] + ([] if nocache else ["--preload-pcap"]) + \
                  (["--topspeed"] if top else []) + [path]
        cmds.append((target_label((kind, value)), cmd))
    return cmds


def run_pcap_replays(path, targets, loops, nocache, duration, how, top=False):
    """Replay path on all targets at once; stop after duration seconds (0 = let them finish) or on Ctrl-C."""
    import subprocess
    try:
        cmds = replay_commands(path, targets, loops, nocache, top)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 1
    print("%s: %s, %s%s. Ctrl-C to stop." % (
        " + ".join(label for label, _ in cmds), how,
        "looping until stopped" if loops == 0 else "%d pass%s" % (loops, "es" if loops > 1 else ""),
        ", stop after %gs" % duration if duration else ""), flush=True)
    if len(cmds) > 1:
        print("note: each tool preloads the file first, so the targets can start a moment apart", file=sys.stderr)
    for _, cmd in cmds:
        print("$ " + " ".join(cmd), flush=True)

    t_start = time.monotonic()
    procs = [(label, subprocess.Popen(cmd)) for label, cmd in cmds]
    deadline = t_start + duration if duration else None
    try:
        while any(p.poll() is None for _, p in procs):
            if deadline and time.monotonic() >= deadline:
                break
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass                                     # the tools got the SIGINT too (same process group)
    for _, p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)         # same as Ctrl-C: the tools stop and print their stats
    rc = 0
    for label, p in procs:
        try:
            code = p.wait(timeout=10)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            p.kill()
            code = p.wait()
        print("done: %s (%s) exited with %d after %.1fs" % (os.path.basename(p.args[0]), label, code,
                                                             time.monotonic() - t_start))
        if code not in (0, -signal.SIGINT, 130):
            rc = 1
    return rc


def napatech_generate_main(name, port, args):
    """PROTOCOL PORT SPEED [fragment[=N%]] [wire] [duration=S] [mtu=N] [workers=N] [mirror=TARGET ...]
                           [pcap [pcapsize=MB] [loop=N] [nocache] [keep]]"""
    if not args:
        print("missing SPEED (examples: 400M, 4G, 2.5G)", file=sys.stderr)
        return 2
    pcap_words = ("pcap", "pcapsize", "loop", "nocache", "keep")
    try:
        cfg, rest = parse_generator_args(name, args[0], args[1:], extra=pcap_words)
        cfg["targets"] = [("nt", port)] + [parse_target(m) for m in cfg["mirrors"]]
        use_pcap = "pcap" in rest
        size_mb, loops = NT_PCAP_SIZE_MB, 0
        for o in rest:
            if o.startswith("pcapsize="):
                size_mb = float(o[9:])
            elif o.startswith("loop="):
                loops = int(o[5:])
            elif o not in ("pcap", "nocache", "keep"):
                raise ValueError("unknown option '%s'" % o)
        if not use_pcap and rest:
            raise ValueError("%s only applies together with 'pcap'" % ", ".join(rest))
        if size_mb <= 0 or loops < 0:
            raise ValueError("pcapsize must be > 0 and loop >= 0")
    except ValueError as e:
        print(str(e) if str(e) else "bad option value", file=sys.stderr)
        return 2
    set_macs(cfg, bytes.fromhex(NT_SRC_MAC.replace(":", "")))

    if not use_pcap:                             # default: live generation through libntapi (+ mirrors)
        err = check_targets(cfg["targets"], cfg["rate"])
        if err:
            print(err, file=sys.stderr)
            return 1
        return run_replay_workers(cfg, max_workers=NT_MAX_TX_STREAMS)

    share = cfg["frag_share"]
    frag_tag = "" if not share else "-fragmented" if share >= 1 else "-fragmented%g" % (share * 100)
    path, temporary = scratch_pcap("keep" in rest, lambda: output_path(
        os.path.join(os.getcwd(), "generated"), "%s%s-%gM" % ("-".join(cfg["layers"]), frag_tag, cfg["rate"] / 1e6)))
    try:
        print("generating %g MB of %s into %s" % (size_mb, describe(cfg), path), flush=True)
        counts = {}
        frames, nbytes, span, _ = write_timed_pcap(generated_records(cfg, size_mb * 1e6, counts), path, "rate",
                                                   cfg["rate"], cfg["overhead"])
        print("%s frames, %s groups (%s fragmented = %.2f%%), %.3f MB = %.3f s per pass%s" % (
            format(frames, ","), format(counts["groups"], ","), format(counts["fragmented"], ","),
            100.0 * counts["fragmented"] / counts["groups"], nbytes / 1e6, span / 1e9,
            "" if temporary else " (kept as %s)" % path), flush=True)
        if loops != 1:
            print("note: every pass repeats the same packets, so (src, dst, IP ID) tuples are only unique "
                  "within one pass", file=sys.stderr)
        return run_pcap_replays(path, cfg["targets"], loops, "nocache" in rest, cfg["duration"],
                                "%s from a pre-built pcap" % describe(cfg))
    finally:
        if temporary and os.path.exists(path):
            os.unlink(path)


def napatech_main(args):
    """args = FILE PORT [SPEED | x=N | pps=N | topspeed] [loop=N] [wire] [duration=S] [nocache] [keep]
                [mirror=TARGET ...]
           or PROTOCOL PORT SPEED [generator options] (see napatech_generate_main)"""
    if len(args) < 2:
        print("usage: packet-mod.py napatech <file.pcap> <PORT> [SPEED | x=N | pps=N | topspeed] "
              "[loop=N] [wire] [duration=S] [nocache] [keep] [mirror=TARGET]\n"
              "       packet-mod.py napatech <PROTOCOL> <PORT> <SPEED> [fragment[=N%]] [wire] [duration=S] "
              "[mtu=N] [workers=N] [mirror=TARGET] [pcap [pcapsize=MB] [loop=N] [nocache] [keep]]\n"
              "TARGET = nt:PORT or a network interface", file=sys.stderr)
        return 2
    path, port = args[0], args[1]
    if not port.isdigit():
        print("PORT must be a Napatech port number (0, 1, ...), got '%s'" % port, file=sys.stderr)
        return 2
    if not os.path.isfile(path):
        if is_layer_spec(path):
            return napatech_generate_main(path, int(port), args[2:])
        if "+" in path:                          # a layer stack with a mistake: say which
            try:
                parse_layers(path)
            except ValueError as e:
                print(e, file=sys.stderr)
                return 2
        print("'%s' is neither a pcap file nor a protocol (%s)" % (path, ", ".join(PROTOCOLS)), file=sys.stderr)
        return 2

    mode, value, overhead, loops, duration, nocache, keep = "original", 0.0, 0, 1, 0.0, False, False
    targets = [("nt", int(port))]
    try:
        for opt in args[2:]:
            o = opt.lower()
            if o.startswith("mirror=") and len(o) > 7:
                try:
                    targets.append(parse_target(opt[7:]))
                except ValueError as e:
                    print(e, file=sys.stderr)
                    return 2
            elif o in ("topspeed", "top", "max", "linerate"):
                mode = "top"
            elif o.startswith(("x=", "multiplier=")):
                mode, value = "multiply", float(o.split("=", 1)[1])
            elif o.startswith("pps="):
                mode, value = "pps", float(o[4:])
            elif o.startswith("loop="):
                loops = int(o[5:])
            elif o == "wire":
                overhead = WIRE_OVERHEAD
            elif o.startswith("duration="):
                duration = float(o[9:])
            elif o == "nocache":
                nocache = True
            elif o == "keep":
                keep = True
            elif o[:1].isdigit():
                mode, value = "rate", parse_rate(o)
            else:
                print("unknown option '%s'" % opt, file=sys.stderr)
                return 2
    except ValueError:
        print("bad option value in: %s" % " ".join(args[2:]), file=sys.stderr)
        return 2
    if mode in ("rate", "pps", "multiply") and value <= 0:
        print("speed / pps / multiplier must be greater than 0", file=sys.stderr)
        return 2
    if loops < 0 or duration < 0:
        print("loop and duration must be >= 0 (loop=0 repeats until Ctrl-C)", file=sys.stderr)
        return 2
    if overhead and mode != "rate":
        print("note: 'wire' only matters together with a bit rate (SPEED)", file=sys.stderr)

    try:
        replay_commands(path, targets, loops, nocache, False)     # fail early if a tool is missing
    except ValueError as e:
        print(e, file=sys.stderr)
        return 1
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("warning: the Napatech driver usually needs root", file=sys.stderr)

    if mode == "original":                       # untouched: the tools read pcap and pcapng themselves
        return run_pcap_replays(path, targets, loops, nocache, duration, "original timing")

    send_path, temporary = scratch_pcap(keep, lambda: output_path(path, "nt-" + {
        "rate": "%gM" % (value / 1e6), "pps": "%gpps" % value, "multiply": "x%g" % value, "top": "topspeed"}[mode]))
    try:
        try:
            frames, nbytes, span, truncated = write_retimed_pcap(path, send_path, mode, value, overhead)
        except (ValueError, struct.error) as e:
            print("cannot read %s: %s" % (path, e), file=sys.stderr)
            return 2
        if not frames:
            print("no packets in %s" % path, file=sys.stderr)
            return 2
        if truncated:
            print("warning: %d packets were captured truncated (snaplen) and are sent at their "
                  "captured length" % truncated, file=sys.stderr)
        how = {"rate": "%.3f Gbit/s (%s)" % (value / 1e9, "wire rate" if overhead else "frame bytes"),
               "pps": "%s packets/s" % format(value, ",.0f"),
               "multiply": "%gx original timing" % value, "top": "line rate"}[mode]
        per_pass = (" = %.3f s per pass" % (span / 1e9)) if mode != "top" else ""
        print("%s: %s frames, %.3f MB%s" % (os.path.basename(path), format(frames, ","), nbytes / 1e6, per_pass))
        if not temporary:
            print("retimed pcap kept as %s" % send_path)
        return run_pcap_replays(send_path, targets, loops, nocache, duration, how, top=mode == "top")
    finally:
        if temporary and os.path.exists(send_path):
            os.unlink(send_path)


# --------------------------------------------------------------------------
# serve mode: HTTP API + web UI to run and reconfigure the generator while it runs, or to
# replay a pcap (uploaded, or picked with the server-side file browser) on the targets
#   packet-mod.py serve [listen=HOST:PORT] [config=FILE.json] [uploads=DIR] [browse=DIR] [start]
# The API runs in threads of this process; the senders are separate processes (generator
# workers, or ntpcap_replay / tcpreplay), so serving requests never slows the packet path.
# --------------------------------------------------------------------------
SERVE_LISTEN = "%s:%d" % (env("SERVE_HOST", "0.0.0.0"), env("SERVE_PORT", 8080, int))
SERVE_CONFIG = env("SERVE_CONFIG", "", "path") if os.environ.get("PMOD_SERVE_CONFIG", "").strip() else None
SERVE_AUTOSTART = env("SERVE_AUTOSTART", False, bool)
SERVE_HISTORY = env("SERVE_HISTORY", 600, int)            # seconds of 1 s stats samples kept for the UI chart
WEB_DIR = env("WEB_DIR", "web", "path")
UPLOAD_DIR = env("UPLOAD_DIR", "uploads", "path")
BROWSE_ROOT = env("BROWSE_ROOT", "/", "path")             # the file browser shows folders below this only
PCAP_EXTENSIONS = tuple(e.lower() if e.startswith(".") else "." + e.lower()
                        for e in env("PCAP_EXTENSIONS", ".pcap,.pcapng,.cap,.dmp", "list"))
PCAP_INFO_SECONDS = env("PCAP_INFO_SECONDS", 3.0, float)  # time limit for scanning a file for /api/pcapinfo
TOOL_LOG_LINES = env("TOOL_LOG_LINES", 200, int)          # replay-tool output lines kept for the UI
DEFAULT_SETTINGS = {"mode": env("DEFAULT_MODE", "generate"), "layers": env("DEFAULT_LAYERS", "gre"),
                    "rate": env("DEFAULT_RATE", "100M"), "wire": env("DEFAULT_WIRE", False, bool),
                    "fragment_percent": env("DEFAULT_FRAGMENT_PERCENT", 0.0, float), "mtu": REPLAY_DEFAULT_MTU,
                    "workers": env("DEFAULT_WORKERS", 0, int), "targets": env("DEFAULT_TARGETS", "", "list"),
                    "duration": env("DEFAULT_DURATION", 0.0, float), "pcap_file": env("DEFAULT_PCAP_FILE", ""),
                    "pcap_speed": env("DEFAULT_PCAP_SPEED", "original"), "loop": env("DEFAULT_LOOP", 1, int),
                    "nocache": env("DEFAULT_NOCACHE", False, bool)}
PROTOCOL_INFO = {
    "vlan": "IEEE 802.1Q tag", "qinq": "IEEE 802.1ad S-tag + C-tag", "vntag": "Cisco VN-Tag (0x8926)",
    "fabricpath": "Cisco FabricPath (0x8903)", "trill": "TRILL, RFC 6325 (0x22F3)",
    "ppp": "PPPoE session + PPP, RFC 2516", "none": "no extra layer (plain IP)",
    "nvgre": "NVGRE, RFC 7637", "l2tp": "L2TPv2 over UDP 1701", "lisp": "LISP data plane, UDP 4341",
    "geneve": "GENEVE, UDP 6081", "vxlan": "VXLAN, UDP 4789", "gre": "GRE with key + sequence",
    "gtp": "GTPv1-U, UDP 2152",
}


def parse_pcap_speed(text):
    """'original' | 'topspeed' | '4G' | 'x=10' | 'pps=100000' -> (mode, value) for write_retimed_pcap."""
    t = str(text).strip().lower().replace(" ", "")
    if t in ("", "original", "orig", "asis"):
        return "original", 0.0
    if t in ("topspeed", "top", "max", "linerate"):
        return "top", 0.0
    try:
        if t.startswith(("x=", "x", "multiplier=")):
            value = float(t.split("=", 1)[1] if "=" in t else t[1:])
            mode = "multiply"
        elif t.startswith("pps="):
            mode, value = "pps", float(t[4:])
        else:
            mode, value = "rate", parse_rate(t)
    except ValueError:
        value = 0
    if value <= 0:
        raise ValueError("bad pcap_speed '%s' (original, topspeed, 4G, x=10, pps=100000)" % text)
    return mode, value


def pcap_magic(path):
    """'pcap' / 'pcapng' / None from the first 4 bytes."""
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
    except OSError:
        return None
    return "pcapng" if magic == PCAPNG_MAGIC else "pcap" if magic in PCAP_MAGICS else None


def pcap_info(path, limit=PCAP_INFO_SECONDS):
    """Packets, bytes, duration and average rate of a capture (partial if it takes longer than limit)."""
    kind = pcap_magic(path)
    if not kind:
        raise ValueError("%s is not a pcap or pcapng file" % path)
    frames = nbytes = 0
    first = last = None
    t_end = time.monotonic() + limit
    partial = False
    try:
        for ts, data, _ in iter_pcap(path):
            frames += 1
            nbytes += len(data)
            first = ts if first is None else first
            last = ts
            if not frames % 4096 and time.monotonic() > t_end:
                partial = True
                break
    except (ValueError, struct.error) as e:
        raise ValueError("cannot read %s: %s" % (path, e))
    span = (last - first) / 1e9 if frames > 1 else 0.0
    return {"path": path, "format": kind, "size": os.path.getsize(path), "frames": frames, "bytes": nbytes,
            "duration_s": round(span, 6), "avg_gbps": round(nbytes * 8 / span / 1e9, 4) if span > 0 else None,
            "partial": partial}


def settings_to_cfg(settings):
    """API settings (JSON) -> (cfg, normalized settings). Raises ValueError."""
    s = dict(DEFAULT_SETTINGS)
    unknown = set(settings) - set(DEFAULT_SETTINGS)
    if unknown:
        raise ValueError("unknown setting(s): %s" % ", ".join(sorted(unknown)))
    s.update(settings)
    if s["mode"] not in ("generate", "pcap"):
        raise ValueError("mode must be 'generate' or 'pcap'")
    layers = parse_layers(s["layers"])
    try:
        rate = float(s["rate"]) if isinstance(s["rate"], (int, float)) else parse_rate(str(s["rate"]))
    except ValueError:
        rate = 0
    if rate <= 0:
        raise ValueError("bad rate '%s' (examples: 400M, 2.5G, or bits per second as a number)" % s["rate"])
    try:
        float(str(s["fragment_percent"]).rstrip("%"))
    except ValueError:
        raise ValueError("bad fragment_percent '%s' (0..100)" % s["fragment_percent"])
    share = parse_share(str(s["fragment_percent"]))
    mtu, workers, duration, loops = int(s["mtu"]), int(s["workers"]), float(s["duration"]), int(s["loop"])
    if not 576 <= mtu <= 16000:
        raise ValueError("mtu must be 576..16000")
    if workers < 0 or duration < 0 or loops < 0:
        raise ValueError("workers, duration and loop must be >= 0 (loop 0 = until stopped)")
    if isinstance(s["targets"], str):
        s["targets"] = [t for t in s["targets"].replace(",", " ").split() if t]
    targets = [parse_target(str(t)) for t in s["targets"]]
    if len(set(targets)) != len(targets):
        raise ValueError("a target is listed twice")
    speed = parse_pcap_speed(s["pcap_speed"])
    pcap_file = str(s["pcap_file"] or "")
    if pcap_file:
        pcap_file = os.path.abspath(pcap_file)
    cfg = {"mode": s["mode"], "layers": layers, "name": stack_label(layers), "frag_share": share,
           "fragment": share > 0, "mtu": mtu, "rate": rate, "overhead": WIRE_OVERHEAD if s["wire"] else 0,
           "duration": duration, "workers": workers, "targets": targets, "mirrors": [],
           "pcap_file": pcap_file, "pcap_speed": speed, "loop": loops, "nocache": bool(s["nocache"])}
    s.update(layers=layers, rate=s["rate"] if isinstance(s["rate"], str) else rate, wire=bool(s["wire"]),
             fragment_percent=share * 100, mtu=mtu, workers=workers, duration=duration, loop=loops,
             targets=[t if k == "if" else "nt:%d" % t for k, t in targets], pcap_file=pcap_file,
             nocache=bool(s["nocache"]), pcap_speed=str(s["pcap_speed"]))
    return cfg, s


def describe_pcap(cfg):
    mode, value = cfg["pcap_speed"]
    speed = {"original": "original timing", "top": "line rate", "multiply": "%gx original timing" % value,
             "pps": "%s packets/s" % format(value, ",.0f"),
             "rate": "%.3f Gbit/s (%s)" % (value / 1e9, "wire rate" if cfg["overhead"] else "frame bytes")}[mode]
    return "replay %s at %s, %s" % (os.path.basename(cfg["pcap_file"]) or "(no file)", speed,
                                    "looping" if cfg["loop"] == 0 else "%d pass%s" % (cfg["loop"],
                                                                                    "es" if cfg["loop"] > 1 else ""))


def live_part(cfg):
    return {k: cfg[k] for k in LIVE_KEYS}


def wanted_workers(cfg):
    ncpu = os.cpu_count() or 1
    n = cfg["workers"] or max(1, min(ncpu, math.ceil(cfg["rate"] / 8000 / REPLAY_FPS_PER_WORKER)))
    return min(n, NT_MAX_TX_STREAMS) if any(k == "nt" for k, _ in cfg["targets"]) else n


def napatech_ports():
    """Port numbers of the installed Napatech adapters, from adapterinfo ([] if none)."""
    import re
    import subprocess
    tool = napatech_file("bin", "adapterinfo")
    if not tool:
        return []
    try:
        out = subprocess.run([tool], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    ports = []
    for lo, hi in re.findall(r"Port Range:\s*(\d+)\s*-\s*(\d+)", out):
        ports.extend(range(int(lo), int(hi) + 1))
    return ports


def list_interfaces():
    out = []
    for name in sorted(os.listdir("/sys/class/net")):
        d = "/sys/class/net/" + name

        def rd(f, default=""):
            try:
                return open(os.path.join(d, f)).read().strip()
            except OSError:
                return default
        try:
            speed = int(rd("speed", "-1"))
        except ValueError:
            speed = -1
        out.append({"name": name, "mac": rd("address"), "mtu": int(rd("mtu", "0") or 0), "state": rd("operstate"),
                    "speed_mbps": speed if speed > 0 else None})
    return out


def file_entry(path):
    st = os.stat(path)
    return {"name": os.path.basename(path), "path": path, "size": st.st_size, "mtime": int(st.st_mtime)}


def safe_upload_name(name):
    """A plain file name (no directories) with a pcap extension, from what the browser sent."""
    import re
    base = os.path.basename(str(name).replace("\\", "/")).strip()
    base = re.sub(r"[^A-Za-z0-9._+-]", "_", base).lstrip(".") or "upload.pcap"
    if not base.lower().endswith(PCAP_EXTENSIONS):
        base += ".pcap"
    return base[:200]


class Controller:
    """Owns the settings and what is running; every method is safe to call from API threads."""

    def __init__(self, settings=None, save_path=None, upload_dir=UPLOAD_DIR, browse_root=BROWSE_ROOT):
        import collections
        import threading
        self.lock = threading.RLock()
        self.settings = settings_to_cfg(settings or {})[1]
        self.save_path = save_path
        self.upload_dir = os.path.abspath(upload_dir)
        self.browse_root = os.path.realpath(browse_root)
        self.run = None
        self.history = collections.deque(maxlen=SERVE_HISTORY)
        self.message = "stopped"
        self.ports_cache = None
        threading.Thread(target=self._sampler, name="stats-sampler", daemon=True).start()

    # ---- running -------------------------------------------------------------------------
    def start(self):
        with self.lock:
            if self.run:
                raise RuntimeError("already running")
            cfg, _ = settings_to_cfg(self.settings)
            if not cfg["targets"]:
                raise ValueError("no target: add an interface or nt:PORT to targets")
            if cfg["mode"] == "pcap":
                return self._start_pcap(cfg)
            err = check_targets(cfg["targets"], cfg["rate"])
            if err:
                raise ValueError(err)
            kind, value = cfg["targets"][0]
            smac = (bytes.fromhex(NT_SRC_MAC.replace(":", "")) if kind == "nt" else
                    bytes.fromhex(open("/sys/class/net/%s/address" % value).read().strip().replace(":", "")))
            set_macs(cfg, smac)
            workers = wanted_workers(cfg)
            ctx = mp.get_context("fork")
            live = LiveConfig(ctx)
            version = live.publish(live_part(cfg))
            stats = ctx.RawArray("Q", STATS_SLOTS * workers)
            stop = ctx.Event()
            procs = [ctx.Process(target=replay_worker, args=(i, workers, cfg, stats, stop, live), daemon=True)
                     for i in range(workers)]
            for p in procs:
                p.start()
            self.run = {"kind": "generate", "cfg": cfg, "workers": workers, "procs": procs, "stats": stats,
                        "stop": stop, "live": live, "version": version, "started": time.time(), "last": None}
            self.message = "running %s on %s, %d worker(s)" % (describe(cfg), ", ".join(
                target_label(t) for t in cfg["targets"]), workers)
            print(self.message, flush=True)

    def _start_pcap(self, cfg):
        """Check the file and the tools now; retime (if needed) and launch in a background thread."""
        import collections
        import threading
        path = cfg["pcap_file"]
        if not path:
            raise ValueError("no pcap file selected: upload one or pick one with the file browser")
        if not os.path.isfile(path):
            raise ValueError("pcap file not found: %s" % path)
        if not pcap_magic(path):
            raise ValueError("%s is not a pcap or pcapng file" % path)
        mode, value = cfg["pcap_speed"]
        replay_commands(path, cfg["targets"], cfg["loop"], cfg["nocache"], False)   # raises if a tool is missing
        err = check_targets(cfg["targets"])
        if err:
            raise ValueError(err)
        run = {"kind": "pcap", "cfg": cfg, "state": "preparing", "procs": [], "tmp": None,
               "cancel": threading.Event(), "started": time.time(), "info": None, "error": None,
               "log": collections.deque(maxlen=TOOL_LOG_LINES), "replay_started": None}
        self.run = run
        self.message = "preparing: %s on %s" % (describe_pcap(cfg), ", ".join(target_label(t) for t in cfg["targets"]))
        print(self.message, flush=True)
        threading.Thread(target=self._pcap_thread, args=(run,), name="pcap-replay", daemon=True).start()

    def _pcap_thread(self, run):
        import subprocess
        import threading
        cfg = run["cfg"]
        path = cfg["pcap_file"]
        mode, value = cfg["pcap_speed"]
        try:
            if mode == "original":
                send_path = path
                info = pcap_info(path)
                run["info"] = {"frames": info["frames"], "bytes": info["bytes"], "per_pass_s": info["duration_s"],
                               "partial": info["partial"]}
            else:
                send_path, _ = scratch_pcap(False, None)
                run["tmp"] = send_path

                def records():
                    for i, rec in enumerate(iter_pcap(path)):
                        if not i % 4096 and run["cancel"].is_set():
                            raise RuntimeError("cancelled")
                        yield rec
                frames, nbytes, span, truncated = write_retimed_pcap_records(records(), send_path, mode, value,
                                                                             cfg["overhead"])
                if not frames:
                    raise ValueError("no packets in %s" % path)
                run["info"] = {"frames": frames, "bytes": nbytes, "per_pass_s": round(span / 1e9, 6),
                               "partial": False, "truncated": truncated}
            cmds = replay_commands(send_path, cfg["targets"], cfg["loop"], cfg["nocache"], mode == "top")
            with self.lock:
                if run["cancel"].is_set() or self.run is not run:
                    raise RuntimeError("cancelled")
                for label, cmd in cmds:
                    run["log"].append("$ " + " ".join(cmd))
                    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
                    run["procs"].append((label, p))
                    threading.Thread(target=self._read_tool, args=(run, label, p), daemon=True).start()
                run["state"] = "replaying"
                run["replay_started"] = time.time()
                self.message = "replaying: %s on %s" % (describe_pcap(cfg), ", ".join(label for label, _ in cmds))
                print(self.message, flush=True)
        except Exception as e:                   # noqa: BLE001 - reported to the UI, the server keeps going
            with self.lock:
                if self.run is run:
                    run["error"] = str(e)
                    self._cleanup_pcap(run)
                    self.run = None
                    self.message = "pcap replay failed: %s" % e if str(e) != "cancelled" else "stopped"
                    print(self.message, flush=True)

    @staticmethod
    def _read_tool(run, label, proc):
        """Keep the last lines a replay tool prints (progress lines end in \\r) for the UI."""
        buf = b""
        while True:
            chunk = proc.stdout.read1(4096) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
            if not chunk:
                break
            buf += chunk
            parts = buf.replace(b"\r", b"\n").split(b"\n")
            buf = parts.pop()
            for line in parts:
                text = line.decode(errors="replace").rstrip()
                if text:
                    run["log"].append("[%s] %s" % (label, text))
        if buf.strip():
            run["log"].append("[%s] %s" % (label, buf.decode(errors="replace").strip()))

    def _cleanup_pcap(self, run):
        run["cancel"].set()
        for _, p in run["procs"]:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)    # the tools stop cleanly and print their totals
        for label, p in run["procs"]:
            try:
                p.wait(10)
            except Exception:                    # noqa: BLE001
                p.kill()
                p.wait()
            run["log"].append("[%s] exited with %s" % (label, p.returncode))
        if run["tmp"] and os.path.exists(run["tmp"]):
            os.unlink(run["tmp"])
            run["tmp"] = None
        self.last_pcap = run

    def stop(self, message="stopped"):
        with self.lock:
            run, self.run = self.run, None
            if not run:
                return
            if run["kind"] == "pcap":
                self._cleanup_pcap(run)
            else:
                run["stop"].set()
                for p in run["procs"]:
                    p.join(5)
                    if p.is_alive():
                        p.kill()
                        p.join()
                self._sample(run)
            self.message = message
            print(message, flush=True)

    def update(self, changes, replace=False):
        """Change the settings; a running generator takes them live, or restarts if it must."""
        with self.lock:
            merged = dict(changes) if replace else dict(self.settings, **changes)
            cfg, settings = settings_to_cfg(merged)
            old = self.settings
            self.settings = settings
            self._save()
            run = self.run
            if not run:
                return "saved"
            if run["kind"] == "pcap" or cfg["mode"] == "pcap":
                if settings == old:
                    return "unchanged"
                restart = True                   # a replay cannot change on the fly: start it again
            else:
                restart = (cfg["targets"] != run["cfg"]["targets"] or cfg["duration"] != run["cfg"]["duration"]
                           or wanted_workers(cfg) != run["workers"])
            if restart:
                self.stop("restarting with the new settings")
                try:
                    self.start()
                except (ValueError, RuntimeError, OSError):
                    self.settings = old
                    self._save()
                    raise
                return "restarted"
            run["version"] = run["live"].publish(live_part(cfg))
            run["cfg"].update(live_part(cfg))
            self.message = "running %s on %s, %d worker(s)" % (describe(run["cfg"]), ", ".join(
                target_label(t) for t in run["cfg"]["targets"]), run["workers"])
            return "live"

    def add_layer(self, layer, position=0):
        layers = list(self.settings["layers"])
        if layers == ["none"]:
            layers = []
        position = max(0, min(int(position), len(layers)))
        layers.insert(position, layer)
        return self.update({"layers": layers})

    def remove_layer(self, which):
        layers = list(self.settings["layers"])
        if str(which).isdigit():
            idx = int(which)
            if not 0 <= idx < len(layers):
                raise ValueError("no layer at position %s" % which)
        else:
            key = LAYER_ALIASES.get(str(which).lower(), str(which).lower())
            if key not in layers:
                raise ValueError("layer '%s' is not in the stack %s" % (which, stack_label(layers)))
            idx = layers.index(key)
        del layers[idx]
        return self.update({"layers": layers or ["none"]})

    def _save(self):
        if self.save_path:
            import json
            tmp = self.save_path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.settings, f, indent=2)
            os.replace(tmp, self.save_path)

    # ---- files -----------------------------------------------------------------------------
    def save_upload(self, name, stream, length):
        """Stream an upload into the upload folder; keep it only if it is a pcap / pcapng."""
        if length <= 0:
            raise ValueError("empty upload (send the file as the request body with a Content-Length)")
        os.makedirs(self.upload_dir, exist_ok=True)
        base = safe_upload_name(name)
        stem, ext = os.path.splitext(base)
        path, n = os.path.join(self.upload_dir, base), 1
        while os.path.exists(path):
            path = os.path.join(self.upload_dir, "%s-%d%s" % (stem, n, ext))
            n += 1
        left = length
        try:
            with open(path, "wb") as f:
                while left > 0:
                    chunk = stream.read(min(left, 1 << 20))
                    if not chunk:
                        raise ValueError("upload ended early (%d of %d bytes)" % (length - left, length))
                    f.write(chunk)
                    left -= len(chunk)
            if not pcap_magic(path):
                raise ValueError("not a pcap or pcapng file")
        except BaseException:
            if os.path.exists(path):
                os.unlink(path)
            raise
        print("uploaded %s (%d bytes)" % (path, length), flush=True)
        return file_entry(path)

    def uploads(self):
        if not os.path.isdir(self.upload_dir):
            return []
        out = [file_entry(os.path.join(self.upload_dir, n)) for n in sorted(os.listdir(self.upload_dir))
               if n.lower().endswith(PCAP_EXTENSIONS) and os.path.isfile(os.path.join(self.upload_dir, n))]
        return sorted(out, key=lambda e: -e["mtime"])

    def delete_upload(self, name):
        path = os.path.join(self.upload_dir, os.path.basename(name))
        if not os.path.isfile(path):
            raise ValueError("no uploaded file named %s" % name)
        with self.lock:
            run = self.run
            if run and run["kind"] == "pcap" and run["cfg"]["pcap_file"] == path:
                raise RuntimeError("%s is being replayed: stop first" % name)
            os.unlink(path)
            if self.settings.get("pcap_file") == path:
                self.settings = dict(self.settings, pcap_file="")
                self._save()

    def browse(self, path):
        """Folders and pcap files in path (inside the browse root)."""
        real = os.path.realpath(path or self.browse_root)
        if real != self.browse_root and not real.startswith(self.browse_root.rstrip("/") + "/"):
            raise ValueError("outside the browsable folder %s" % self.browse_root)
        if not os.path.isdir(real):
            raise ValueError("not a folder: %s" % real)
        dirs, files = [], []
        try:
            names = sorted(os.listdir(real), key=str.lower)
        except OSError as e:
            raise ValueError("cannot list %s: %s" % (real, e.strerror))
        for name in names:
            full = os.path.join(real, name)
            try:
                if os.path.isdir(full):
                    dirs.append(name)
                elif name.lower().endswith(PCAP_EXTENSIONS) and os.path.isfile(full):
                    files.append(file_entry(full))
            except OSError:
                continue
        parent = os.path.dirname(real) if real != self.browse_root else None
        return {"path": real, "parent": parent, "root": self.browse_root, "dirs": dirs, "files": files}

    # ---- stats ---------------------------------------------------------------------------
    def _sample(self, run):
        s = list(run["stats"])
        tot = [sum(s[j::STATS_SLOTS]) for j in range(6)]
        applied = min(s[6::STATS_SLOTS]) if s else 0
        now = time.time()
        sample = {"t": round(now, 3), "frames": tot[0], "bytes": tot[1], "groups": tot[2], "errors": tot[3],
                  "fragmented": tot[5], "gbps": 0.0, "fps": 0.0, "gps": 0.0, "frag_pct": 0.0,
                  "target_gbps": run["cfg"]["rate"] / 1e9, "applied": applied >= run["version"]}
        last = run["last"]
        if last:
            dt = now - last["t"]
            if dt > 0:
                ovh = run["cfg"]["overhead"]
                dframes = tot[0] - last["frames"]
                sample["gbps"] = round(((tot[1] - last["bytes"]) + ovh * dframes) * 8 / dt / 1e9, 4)
                sample["fps"] = round(dframes / dt)
                dgroups = tot[2] - last["groups"]
                sample["gps"] = round(dgroups / dt)
                sample["frag_pct"] = round(100.0 * (tot[5] - last["fragmented"]) / dgroups, 2) if dgroups else 0.0
        run["last"] = sample
        self.history.append(sample)
        return sample

    def _sampler(self):
        while True:
            time.sleep(1.0)
            with self.lock:
                run = self.run
                if not run:
                    continue
                if run["kind"] == "pcap":
                    if run["state"] == "replaying" and all(p.poll() is not None for _, p in run["procs"]):
                        codes = [p.returncode for _, p in run["procs"]]
                        ok = all(c in (0, -signal.SIGINT, 130) for c in codes)
                        self.stop("pcap replay finished" if ok else
                                  "pcap replay ended with errors (exit codes %s) - see the tool log" % codes)
                    elif (run["state"] == "replaying" and run["cfg"]["duration"]
                          and time.time() - run["replay_started"] >= run["cfg"]["duration"]):
                        self.stop("pcap replay stopped after %gs" % run["cfg"]["duration"])
                    continue
                self._sample(run)
                if not any(p.is_alive() for p in run["procs"]):
                    done = run["cfg"]["duration"] and time.time() - run["started"] >= run["cfg"]["duration"] - 1
                    self.stop("finished (duration reached)" if done else
                              "workers exited - see the server log (target down? permissions?)")

    # ---- views ---------------------------------------------------------------------------
    def state(self):
        with self.lock:
            run = self.run
            cfg = settings_to_cfg(self.settings)[0]
            out = {"running": bool(run), "message": self.message, "settings": self.settings,
                   "description": describe_pcap(cfg) if cfg["mode"] == "pcap" else describe(cfg)}
            last_pcap = run if run and run["kind"] == "pcap" else getattr(self, "last_pcap", None)
            if last_pcap:
                info = last_pcap["info"] or {}
                elapsed = time.time() - last_pcap["replay_started"] if last_pcap["replay_started"] else 0
                per_pass = info.get("per_pass_s") or 0
                out["pcap"] = {"state": last_pcap["state"] if last_pcap is run else
                               "failed" if last_pcap["error"] else "finished",
                               "file": last_pcap["cfg"]["pcap_file"], "info": info, "error": last_pcap["error"],
                               "elapsed": round(elapsed, 1) if last_pcap is run else None,
                               "passes_done": int(elapsed // per_pass) if per_pass and last_pcap is run else None,
                               "expected_gbps": round(info["bytes"] * 8 / per_pass / 1e9, 4)
                               if per_pass and info.get("bytes") else None,
                               "tools": [{"target": label, "running": p.poll() is None, "exit": p.returncode}
                                         for label, p in last_pcap["procs"]],
                               "log": list(last_pcap["log"])[-40:]}
            if run:
                out.update(kind=run["kind"], started=run["started"], uptime=round(time.time() - run["started"], 1),
                           targets=[target_label(t) for t in run["cfg"]["targets"]])
                if run["kind"] == "generate":
                    last = run["last"] or {}
                    out.update(workers=run["workers"], stats=last, applied=bool(last.get("applied")))
            elif self.history:
                out["stats"] = self.history[-1]
            return out

    def stats_since(self, since):
        with self.lock:
            return [s for s in self.history if s["t"] > since]

    def targets(self):
        if self.ports_cache is None:
            self.ports_cache = napatech_ports()
        return {"interfaces": list_interfaces(), "napatech_ports": self.ports_cache}


def make_api_handler(ctl):
    import json
    from http.server import BaseHTTPRequestHandler
    from urllib.parse import urlparse, parse_qs, unquote

    class Handler(BaseHTTPRequestHandler):
        server_version = "packet-mod"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):      # quiet: one line per change, not per poll
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body, indent=1).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if not n:
                return {}
            body = json.loads(self.rfile.read(n))
            if not isinstance(body, dict):
                raise ValueError("JSON object expected")
            return body

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _route(self, method):
            url = urlparse(self.path)
            path = url.path.rstrip("/") or "/"
            query = parse_qs(url.query)
            try:
                if method == "GET" and path in ("/", "/index.html"):
                    try:
                        with open(os.path.join(WEB_DIR, "index.html"), "rb") as f:
                            return self._send(200, f.read(), "text/html; charset=utf-8")
                    except OSError:
                        return self._send(404, {"error": "web/index.html not found next to packet-mod.py"})
                if method == "GET" and path == "/api":
                    return self._send(200, {"endpoints": API_ENDPOINTS})
                if method == "GET" and path == "/api/state":
                    return self._send(200, ctl.state())
                if method == "GET" and path == "/api/stats":
                    return self._send(200, ctl.stats_since(float(query.get("since", ["0"])[0])))
                if method == "GET" and path == "/api/protocols":
                    return self._send(200, [{"name": n, "kind": "l2" if n in L2_ONLY else "ip-tunnel",
                                             "description": PROTOCOL_INFO.get(n, "")}
                                            for n in PROTOCOLS if n not in LAYER_ALIASES])
                if method == "GET" and path == "/api/targets":
                    return self._send(200, ctl.targets())
                if path == "/api/config":
                    if method == "GET":
                        return self._send(200, ctl.settings)
                    if method in ("PUT", "PATCH"):
                        how = ctl.update(self._body(), replace=method == "PUT")
                        self._log("config %s -> %s" % (method, how))
                        return self._send(200, dict(ctl.state(), applied_as=how))
                if method == "POST" and path == "/api/start":
                    body = self._body()
                    with ctl.lock:
                        before = ctl.settings
                        try:
                            if body:
                                ctl.update(body)
                            ctl.start()
                        except Exception:
                            if not ctl.run:              # a failed start leaves the settings as they were
                                ctl.settings = before
                                ctl._save()
                            raise
                    return self._send(200, ctl.state())
                if method == "POST" and path == "/api/stop":
                    ctl.stop()
                    return self._send(200, ctl.state())
                if method == "POST" and path == "/api/layers":
                    body = self._body()
                    how = ctl.add_layer(body.get("layer", ""), body.get("position", 0))
                    return self._send(200, dict(ctl.state(), applied_as=how))
                if method == "DELETE" and path.startswith("/api/layers/"):
                    how = ctl.remove_layer(unquote(path.rsplit("/", 1)[1]))
                    return self._send(200, dict(ctl.state(), applied_as=how))
                if path == "/api/files":
                    if method == "GET":
                        return self._send(200, {"folder": ctl.upload_dir, "files": ctl.uploads()})
                    if method == "POST":
                        name = query.get("name", [""])[0] or self.headers.get("X-File-Name", "")
                        try:
                            length = int(self.headers.get("Content-Length") or 0)
                        except ValueError:
                            length = 0
                        entry = ctl.save_upload(name, self.rfile, length)
                        self._log("uploaded %s" % entry["path"])
                        if query.get("select", ["0"])[0] in ("1", "true", "yes"):
                            ctl.update({"pcap_file": entry["path"], "mode": "pcap"})
                        return self._send(200, entry)
                if method == "DELETE" and path.startswith("/api/files/"):
                    ctl.delete_upload(unquote(path.split("/api/files/", 1)[1]))
                    return self._send(200, {"folder": ctl.upload_dir, "files": ctl.uploads()})
                if method == "GET" and path == "/api/browse":
                    return self._send(200, ctl.browse(query.get("path", [""])[0]))
                if method == "GET" and path == "/api/pcapinfo":
                    return self._send(200, pcap_info(os.path.abspath(query.get("path", [""])[0])))
                return self._send(404, {"error": "no such endpoint: %s %s" % (method, path), "endpoints": API_ENDPOINTS})
            except RuntimeError as e:
                return self._send(409, {"error": str(e)})
            except (ValueError, TypeError, KeyError) as e:
                return self._send(400, {"error": str(e)})
            except OSError as e:
                return self._send(500, {"error": str(e)})

        def _log(self, text):
            print("api %s: %s" % (self.client_address[0], text), flush=True)

        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

        def do_PUT(self):
            self._route("PUT")

        def do_PATCH(self):
            self._route("PATCH")

        def do_DELETE(self):
            self._route("DELETE")

    return Handler


API_ENDPOINTS = [
    "GET    /                 web UI",
    "GET    /api/state        running?, settings, live stats / pcap replay progress",
    "GET    /api/stats?since=T  1 s stats samples newer than unix time T (last 10 min, generator only)",
    "GET    /api/config       current settings",
    "PUT    /api/config       replace the settings (applied live when running)",
    "PATCH  /api/config       change some settings, e.g. {\"rate\": \"2G\", \"fragment_percent\": 5}",
    "POST   /api/start        start (optional body: settings to change first)",
    "POST   /api/stop         stop",
    "POST   /api/layers       add a layer: {\"layer\": \"vlan\", \"position\": 0}  (0 = outermost)",
    "DELETE /api/layers/X     remove a layer by position or name",
    "GET    /api/protocols    available layers",
    "GET    /api/targets      interfaces and Napatech ports",
    "GET    /api/files        uploaded pcaps",
    "POST   /api/files?name=F[&select=1]  upload a pcap / pcapng (raw request body)",
    "DELETE /api/files/F      delete an uploaded pcap",
    "GET    /api/browse?path=D  folders and pcap files on the server",
    "GET    /api/pcapinfo?path=F  packets, duration and average rate of a pcap",
]


def serve_main(args):
    """args = [listen=HOST:PORT] [config=FILE.json] [uploads=DIR] [browse=DIR] [start]"""
    import json
    from http.server import ThreadingHTTPServer
    listen, config_path, autostart, upload_dir, browse_root = (SERVE_LISTEN, SERVE_CONFIG, SERVE_AUTOSTART,
                                                                UPLOAD_DIR, BROWSE_ROOT)
    for opt in args:
        word, _, val = opt.partition("=")
        if word == "listen" and val:
            listen = val if ":" in val else "0.0.0.0:" + val
        elif word == "config" and val:
            config_path = val
        elif word == "uploads" and val:
            upload_dir = val
        elif word == "browse" and val:
            browse_root = val
        elif opt == "start":
            autostart = True
        else:
            print("usage: packet-mod.py serve [listen=HOST:PORT] [config=FILE.json] [uploads=DIR] [browse=DIR] [start]",
                  file=sys.stderr)
            return 2
    if not os.path.isdir(browse_root):
        print("browse=%s is not a folder" % browse_root, file=sys.stderr)
        return 2
    settings = {}
    if config_path and os.path.exists(config_path):
        try:
            with open(config_path) as f:
                settings = json.load(f)
        except (OSError, ValueError) as e:
            print("cannot read %s: %s" % (config_path, e), file=sys.stderr)
            return 2
    try:
        ctl = Controller(settings, config_path, upload_dir, browse_root)
    except ValueError as e:
        print("bad settings in %s: %s" % (config_path or "the PMOD_DEFAULT_* values of %s" % ENV_FILE, e),
              file=sys.stderr)
        return 2
    host, _, port = listen.rpartition(":")
    try:
        server = ThreadingHTTPServer((host or "0.0.0.0", int(port)), make_api_handler(ctl))
    except (OSError, ValueError) as e:
        print("cannot listen on %s: %s" % (listen, e), file=sys.stderr)
        return 1
    server.daemon_threads = True
    print("packet-mod API + web UI on http://%s:%s/  (no authentication - trusted lab networks only)" % (
        host or "0.0.0.0", port), flush=True)
    print("uploads go to %s; the file browser shows %s" % (ctl.upload_dir, ctl.browse_root), flush=True)
    if config_path:
        print("settings are saved to %s" % config_path, flush=True)
    if autostart:
        try:
            ctl.start()
        except (ValueError, RuntimeError, OSError) as e:
            print("cannot start: %s" % e, file=sys.stderr)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    ctl.stop("server shut down")
    server.server_close()
    return 0


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main():
    args = sys.argv[1:]
    if args and args[0] == "serve" and not os.path.isfile(args[0]):
        sys.exit(serve_main(args[1:]))               # HTTP API + web UI
    if args and args[0].lower() in NAPATECH_WORDS and not os.path.isfile(args[0]):
        sys.exit(napatech_main(args[1:]))            # napatech FILE|PROTOCOL PORT ...: Napatech port
    forgot_iface = (len(args) >= 2 and not os.path.isfile(args[0]) and not os.path.isdir("/sys/class/net/" + args[0])
                    and is_layer_spec(args[0]))
    frag_word = len(args) >= 3 and args[2].lower().partition("=")[0] in FRAGMENT_WORDS
    if forgot_iface or (len(args) >= 3 and not os.path.isfile(args[0]) and not frag_word):
        sys.exit(replay_main(args))                  # IFACE PROTOCOL SPEED ...: replay mode
    fragmented = len(args) == 3 and frag_word
    if len(args) not in (2, 3) or (len(args) == 3 and not fragmented):
        sys.exit("usage: python3 packet-mod.py file.pcap PROTOCOL [fragmented[=N%]]\n"
                 "protocols: " + ", ".join(PROTOCOLS))
    frag_share = FRAGMENT_PROBABILITY
    if fragmented and "=" in args[2]:
        try:
            frag_share = parse_share(args[2].partition("=")[2])
        except ValueError as e:
            sys.exit("bad fragment share '%s': %s" % (args[2], e))
        fragmented = frag_share > 0

    in_path = args[0]
    try:
        layers = parse_layers(args[1])
    except ValueError as e:
        sys.exit(str(e))
    name = "-".join(layers)
    inner, outer = stack_split(layers)

    packets = rdpcap(in_path)
    if len(packets) == 0:
        sys.exit("no packets in %s" % in_path)
    if not isinstance(packets[0], Ether):
        sys.exit("only Ethernet (link type 1) captures are supported")

    ctxs = {layer: make_context(fragmented) for layer in layers}     # one coherent tunnel / tag set per run

    def apply_layers(names, frame, pkt):
        for layer in names:
            frame = PROTOCOLS[layer](pkt if pkt is not None else Ether(frame), frame, ctxs[layer])
            pkt = None                           # the next layer sees the new frame
        return frame

    frames = []                      # (time in microseconds, frame bytes)
    nfrag = 0                        # input packets that were actually split
    for pkt in packets:
        raw = raw_bytes(pkt)
        if len(raw) < 14:
            out = [raw]
        elif fragmented and random.random() < frag_share:
            # encapsulate up to the outermost IP tunnel (if any), fragment that IPv4 packet,
            # then add the L2 layers outside it to every fragment
            base = apply_layers(inner, raw, pkt) if inner else raw
            out = [apply_layers(outer, f, None if inner else pkt) for f in fragment_ipv4(base)]
            nfrag += len(out) > 1    # IPv6 / non-IP / already-fragmented packets stay whole
        else:
            out = [apply_layers(inner + outer, raw, pkt)]
        t_us = int(round(float(pkt.time) * 1e6))
        for i, frame in enumerate(out):
            frames.append((t_us + i, frame))     # fragments follow each other by 1 us

    tag = "" if not fragmented else "-fragmented" if frag_share == FRAGMENT_PROBABILITY else "-fragmented%g" % (
        frag_share * 100)
    out_path = output_path(in_path, name + tag)
    write_pcap(out_path, frames)
    print("wrote %d packets to %s" % (len(frames), out_path))
    if fragmented:
        print("fragmented %d of %d input packets (%.2f%%, target %g%%)" % (
            nfrag, len(packets), 100.0 * nfrag / len(packets), frag_share * 100))


if __name__ == "__main__":
    main()