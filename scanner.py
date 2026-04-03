"""
scanner.py — SOC Shield Real-Time Packet Sniffer
=================================================
Uses Scapy to capture live packets, extract metadata,
apply a heuristic pre-filter for volumetric attacks,
and push results to a shared queue consumed by main.py.

Run requirements:
  pip install scapy
  sudo python scanner.py   (root required for raw sockets)
"""

from __future__ import annotations

import time
import queue
import threading
import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logging.warning("Scapy not installed. Running in simulation mode.")

# ─── Logging setup ─────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [SCANNER] %(levelname)s — %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("scanner")

# ─── Constants ─────────────────────────────────────────────
VOLUMETRIC_THRESHOLD  = 100   # requests/sec per source IP → flag as volumetric
WINDOW_SECONDS        = 1     # sliding window for rate calculation
MAX_QUEUE_SIZE        = 2000  # drop oldest if full
PAYLOAD_SAMPLE_BYTES  = 64    # bytes of payload to keep for AI analysis
KNOWN_MALICIOUS_PORTS = {21, 22, 23, 25, 110, 135, 139, 445, 1433, 3389, 4444, 6667}


# ═══════════════════════════════════════════════════════════
#  DATA STRUCTURES
# ═══════════════════════════════════════════════════════════

@dataclass
class PacketRecord:
    """Normalized packet metadata produced by the sniffer."""
    timestamp:    float
    src_ip:       str
    dst_ip:       str
    src_port:     Optional[int]
    dst_port:     Optional[int]
    protocol:     str          # TCP / UDP / ICMP / OTHER
    payload_size: int          # bytes
    payload_hex:  str          # first PAYLOAD_SAMPLE_BYTES in hex
    flags:        str          # TCP flags string e.g. "SA", "F", "R"
    heuristic:    str          # "CLEAN" | "VOLUMETRIC" | "SUSPICIOUS" | "BLOCKED"
    reason:       str          # human-readable heuristic explanation


@dataclass
class _SourceStats:
    """Per-source IP rolling stats."""
    timestamps:  deque = field(default_factory=lambda: deque())
    total_pkts:  int   = 0
    syn_count:   int   = 0
    port_set:    set   = field(default_factory=set)


# ═══════════════════════════════════════════════════════════
#  HEURISTIC ENGINE
# ═══════════════════════════════════════════════════════════

class HeuristicFilter:
    """
    Fast, token-saving pre-filter that classifies packets
    without calling any AI API.

    Rules (in priority order):
    1. Volumetric — source IP exceeds VOLUMETRIC_THRESHOLD req/sec
    2. SYN Flood  — excessive SYN packets without completing handshake
    3. Port Scan  — source hits > 50 distinct ports in 10 seconds
    4. Known-bad port — destination port in KNOWN_MALICIOUS_PORTS
    5. Oversized payload — UDP payload > 8 KB (potential amplification)
    6. CLEAN      — passes all checks
    """

    def __init__(self):
        self._stats: dict[str, _SourceStats] = defaultdict(_SourceStats)
        self._lock  = threading.Lock()
        self._scan_window = 10.0   # seconds for port-scan detection

    def classify(self, record: PacketRecord) -> PacketRecord:
        now = record.timestamp
        src = record.src_ip

        with self._lock:
            s = self._stats[src]
            s.total_pkts += 1

            # Maintain 1-second sliding window for rate
            s.timestamps.append(now)
            while s.timestamps and now - s.timestamps[0] > WINDOW_SECONDS:
                s.timestamps.popleft()

            # Track port diversity for scan detection
            if record.dst_port:
                s.port_set.add((record.dst_port, now))
            # Prune old entries from port set
            s.port_set = {(p, t) for p, t in s.port_set
                         if now - t < self._scan_window}

            current_rate = len(s.timestamps)  # pkts in last second

            # ── Rule 1: Volumetric ─────────────────────────
            if current_rate >= VOLUMETRIC_THRESHOLD:
                record.heuristic = "BLOCKED"
                record.reason    = (
                    f"Volumetrik hücum: {current_rate} paket/san "
                    f"(hədd: {VOLUMETRIC_THRESHOLD})"
                )
                return record

            # ── Rule 2: SYN Flood ──────────────────────────
            if record.protocol == "TCP" and "S" in record.flags and "A" not in record.flags:
                s.syn_count += 1
                if s.syn_count > 80:
                    record.heuristic = "BLOCKED"
                    record.reason    = f"SYN Flood şübhəsi: {s.syn_count} incomplete SYN"
                    return record

            # ── Rule 3: Port Scan ──────────────────────────
            distinct_ports = len({p for p, _ in s.port_set})
            if distinct_ports > 50:
                record.heuristic = "SUSPICIOUS"
                record.reason    = f"Port skan: {distinct_ports} fərqli port ({self._scan_window}s ərzində)"
                return record

            # ── Rule 4: Known malicious destination port ───
            if record.dst_port in KNOWN_MALICIOUS_PORTS:
                record.heuristic = "SUSPICIOUS"
                record.reason    = f"Bilinən zərərli port: {record.dst_port}"
                return record

            # ── Rule 5: Oversized UDP (amplification) ──────
            if record.protocol == "UDP" and record.payload_size > 8192:
                record.heuristic = "SUSPICIOUS"
                record.reason    = f"UDP payload anomaliyası: {record.payload_size} bayt"
                return record

        record.heuristic = "CLEAN"
        record.reason    = "Heuristik yoxlamadan keçdi"
        return record

    def reset_stats(self, src_ip: str):
        with self._lock:
            self._stats.pop(src_ip, None)


# ═══════════════════════════════════════════════════════════
#  PACKET SNIFFER
# ═══════════════════════════════════════════════════════════

class PacketSniffer:
    """
    Wraps Scapy's sniff() in a background thread.
    Parsed + classified PacketRecord objects are pushed
    to `output_queue` for consumption by main.py.
    """

    def __init__(
        self,
        iface:        Optional[str] = None,
        bpf_filter:   str           = "ip",
        output_queue: Optional[queue.Queue] = None,
    ):
        self.iface        = iface
        self.bpf_filter   = bpf_filter
        self.output_queue = output_queue or queue.Queue(maxsize=MAX_QUEUE_SIZE)
        self.heuristic    = HeuristicFilter()
        self._stop_event  = threading.Event()
        self._thread:     Optional[threading.Thread] = None

        self.stats = {
            "total":      0,
            "blocked":    0,
            "suspicious": 0,
            "clean":      0,
        }

    # ── Public API ─────────────────────────────────────────
    def start(self):
        if not SCAPY_AVAILABLE:
            log.warning("Scapy mövcud deyil — simulyasiya rejimi.")
            self._thread = threading.Thread(target=self._simulate, daemon=True)
        else:
            self._thread = threading.Thread(target=self._sniff_loop, daemon=True)

        self._thread.start()
        log.info(f"Sniffer başladı — iface={self.iface or 'auto'}, filter='{self.bpf_filter}'")

    def stop(self):
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3)
        log.info("Sniffer dayandırıldı.")

    def drain(self, max_records: int = 200) -> list[PacketRecord]:
        """Pull up to max_records from the queue (non-blocking)."""
        records = []
        for _ in range(max_records):
            try:
                records.append(self.output_queue.get_nowait())
            except queue.Empty:
                break
        return records

    # ── Internal: real sniff ───────────────────────────────
    def _sniff_loop(self):
        conf.verb = 0  # suppress Scapy output
        sniff(
            iface     = self.iface,
            filter    = self.bpf_filter,
            prn       = self._handle_packet,
            store     = False,
            stop_filter = lambda _: self._stop_event.is_set(),
        )

    def _handle_packet(self, pkt):
        if not pkt.haslayer(IP):
            return

        ip_layer  = pkt[IP]
        proto     = "OTHER"
        src_port  = None
        dst_port  = None
        flags_str = ""
        payload_b = b""

        if pkt.haslayer(TCP):
            proto    = "TCP"
            tcp      = pkt[TCP]
            src_port = tcp.sport
            dst_port = tcp.dport
            flags_str = str(tcp.flags)
            if pkt.haslayer(Raw):
                payload_b = bytes(pkt[Raw].load)[:PAYLOAD_SAMPLE_BYTES]

        elif pkt.haslayer(UDP):
            proto    = "UDP"
            udp      = pkt[UDP]
            src_port = udp.sport
            dst_port = udp.dport
            if pkt.haslayer(Raw):
                payload_b = bytes(pkt[Raw].load)[:PAYLOAD_SAMPLE_BYTES]

        elif pkt.haslayer(ICMP):
            proto = "ICMP"

        record = PacketRecord(
            timestamp    = time.time(),
            src_ip       = ip_layer.src,
            dst_ip       = ip_layer.dst,
            src_port     = src_port,
            dst_port     = dst_port,
            protocol     = proto,
            payload_size = len(pkt),
            payload_hex  = payload_b.hex(),
            flags        = flags_str,
            heuristic    = "CLEAN",
            reason       = "",
        )

        record = self.heuristic.classify(record)
        self._update_stats(record)
        self._enqueue(record)

    def _enqueue(self, record: PacketRecord):
        try:
            self.output_queue.put_nowait(record)
        except queue.Full:
            # Drop oldest to make room
            try:
                self.output_queue.get_nowait()
                self.output_queue.put_nowait(record)
            except queue.Empty:
                pass

    def _update_stats(self, record: PacketRecord):
        self.stats["total"] += 1
        if record.heuristic == "BLOCKED":
            self.stats["blocked"]    += 1
        elif record.heuristic == "SUSPICIOUS":
            self.stats["suspicious"] += 1
        else:
            self.stats["clean"]      += 1

    # ── Simulation fallback (no Scapy) ─────────────────────
    def _simulate(self):
        import random
        FAKE_IPS = [
            "185.220.101.47", "45.142.212.100",
            "194.165.16.85",  "89.248.165.2",
            "103.21.244.22",  "10.0.0.1",
            "192.168.1.100",  "172.16.0.5",
        ]
        PROTOS = ["TCP", "UDP", "ICMP"]

        while not self._stop_event.is_set():
            n_pkts = random.randint(5, 30)
            for _ in range(n_pkts):
                src   = random.choice(FAKE_IPS)
                proto = random.choice(PROTOS)
                dport = random.choice([22, 80, 443, 8080, 3306, 21, 25, 53, 445])
                record = PacketRecord(
                    timestamp    = time.time(),
                    src_ip       = src,
                    dst_ip       = "10.0.0.254",
                    src_port     = random.randint(1024, 65535),
                    dst_port     = dport,
                    protocol     = proto,
                    payload_size = random.randint(40, 9000),
                    payload_hex  = "",
                    flags        = random.choice(["S","SA","F","R","PA","S","S","S"]),
                    heuristic    = "CLEAN",
                    reason       = "",
                )
                record = self.heuristic.classify(record)
                self._update_stats(record)
                self._enqueue(record)
            time.sleep(0.1)


# ═══════════════════════════════════════════════════════════
#  STANDALONE TEST
# ═══════════════════════════════════════════════════════════
if __name__ == "__main__":
    import json

    sniffer = PacketSniffer()
    sniffer.start()
    log.info("Test rejimi: 10 saniyə çəkilir...")

    time.sleep(10)
    records = sniffer.drain()
    sniffer.stop()

    print(f"\n{'═'*60}")
    print(f" Cəmi {len(records)} paket çəkildi")
    print(f" Bloklanmış:  {sniffer.stats['blocked']}")
    print(f" Şübhəli:     {sniffer.stats['suspicious']}")
    print(f" Təmiz:       {sniffer.stats['clean']}")
    print(f"{'═'*60}\n")

    for r in records[:5]:
        print(json.dumps({
            "src":       r.src_ip,
            "dst_port":  r.dst_port,
            "proto":     r.protocol,
            "heuristic": r.heuristic,
            "reason":    r.reason,
        }, ensure_ascii=False, indent=2))
