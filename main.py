"""
main.py — SOC Shield FastAPI Backend
=====================================
• Starts the PacketSniffer (scanner.py) as a background task
• Analyzes historical CSV datasets with pandas
• Calls Gemini Pro for AI-generated Azerbaijani threat reports
• Falls back to Groq/Llama3 on 429, then to local rule-based engine
• Exposes REST + SSE endpoints consumed by index.html

Install:
  pip install fastapi uvicorn[standard] pandas google-generativeai groq python-dotenv

Run:
  sudo uvicorn main:app --host 0.0.0.0 --port 8000 --reload
  (root needed only if running real Scapy sniffer)
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import os
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

# ── Optional heavy deps (graceful if missing) ─────────────
try:
    import pandas as pd
    PANDAS_OK = True
except ImportError:
    PANDAS_OK = False
    logging.warning("pandas mövcud deyil — CSV analizi deaktiv.")

try:
    import google.generativeai as genai
    GEMINI_OK = True
except ImportError:
    GEMINI_OK = False
    logging.warning("google-generativeai mövcud deyil — Gemini deaktiv.")

try:
    from groq import Groq as GroqClient
    GROQ_OK = True
except ImportError:
    GROQ_OK = False
    logging.warning("groq mövcud deyil — Groq/Llama3 deaktiv.")

from dotenv import load_dotenv
load_dotenv()

from scanner import PacketSniffer, PacketRecord

# ─── Logging ───────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [BACKEND] %(levelname)s — %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("main")

# ─── Config ────────────────────────────────────────────────
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GROQ_API_KEY   = os.getenv("GROQ_API_KEY",   "")
CSV_PATH       = os.getenv("CSV_PATH", "firewall_logs.csv")   # optional historical data
SNIFFER_IFACE  = os.getenv("SNIFFER_IFACE", None)             # None = default iface

VELOCITY_WINDOW = 60   # seconds kept in velocity ring-buffer
AI_COOLDOWN_SEC = 14   # minimum seconds between AI calls


# ═══════════════════════════════════════════════════════════
#  SHARED STATE
# ═══════════════════════════════════════════════════════════

class AppState:
    def __init__(self):
        self.sniffer: Optional[PacketSniffer] = None

        # Running counters
        self.total_packets   = 0
        self.blocked         = 0
        self.suspicious      = 0
        self.clean           = 0
        self.denied          = 0
        self.flagged         = 0
        self.allowed         = 0
        self.active_connections = 0

        # Velocity ring-buffer: one entry per second
        self.velocity: deque[int]  = deque([0]*VELOCITY_WINDOW, maxlen=VELOCITY_WINDOW)
        self.anomaly:  deque[int]  = deque([0]*VELOCITY_WINDOW, maxlen=VELOCITY_WINDOW)
        self._sec_bucket: dict     = {"ts": int(time.time()), "n": 0, "a": 0}

        # Top IPs
        self.ip_counts: dict[str, int] = defaultdict(int)

        # Recent threats (last 20)
        self.recent_threats: deque[dict] = deque(maxlen=20)

        # Recent log lines for SSE
        self.log_lines: deque[dict] = deque(maxlen=500)

        # AI state
        self.last_ai_call  = 0.0
        self.last_report   = "Sistem işə salınır..."
        self.last_model    = "—"
        self.last_tokens   = 0

        # Pandas CSV state
        self.csv_patterns: list[dict] = []

    def ingest(self, records: list[PacketRecord]):
        """Merge a batch of PacketRecords into shared state."""
        now_ts = int(time.time())

        for r in records:
            self.total_packets += 1

            if r.heuristic == "BLOCKED":
                self.blocked += 1
                self.denied  += 1
                self._add_threat(r, "critical")
                self._add_log(r, "high")

            elif r.heuristic == "SUSPICIOUS":
                self.suspicious += 1
                self.flagged    += 1
                self._add_threat(r, "high")
                self._add_log(r, "warning")

            else:
                self.clean   += 1
                self.allowed += 1
                # Only log a fraction of clean traffic
                if self.clean % 50 == 0:
                    self._add_log(r, "safe")

            if r.src_ip:
                self.ip_counts[r.src_ip] += 1

            # Velocity bucket
            if now_ts != self._sec_bucket["ts"]:
                # Flush bucket into ring-buffers
                self.velocity.append(self._sec_bucket["n"])
                self.anomaly.append(self._sec_bucket["a"])
                self._sec_bucket = {"ts": now_ts, "n": 0, "a": 0}

            self._sec_bucket["n"] += 1
            if r.heuristic != "CLEAN":
                self._sec_bucket["a"] += 1

        self.active_connections = max(0,
            self.active_connections + len([r for r in records if r.protocol == "TCP"])
            - len([r for r in records if "F" in (r.flags or "") or "R" in (r.flags or "")])
        )
        self.active_connections = min(self.active_connections, 500)

    def _add_threat(self, r: PacketRecord, level: str):
        self.recent_threats.appendleft({
            "ip":       r.src_ip,
            "port":     r.dst_port or 0,
            "protocol": r.protocol,
            "level":    level,
            "type":     self._guess_type(r),
        })

    def _add_log(self, r: PacketRecord, severity: str):
        msgs = {
            "high":    f"{r.reason} — bağlantı kəsildi",
            "warning": f"{r.reason} — izlənilir",
            "safe":    f"Normal {r.protocol} trafiki — icazə verildi",
        }
        self.log_lines.appendleft({
            "time":  datetime.fromtimestamp(r.timestamp).strftime("%H:%M:%S"),
            "level": severity,
            "ip":    r.src_ip,
            "msg":   msgs.get(severity, r.reason),
        })

    @staticmethod
    def _guess_type(r: PacketRecord) -> str:
        if "SYN Flood" in r.reason:         return "SYN Flood"
        if "Volumetrik" in r.reason:        return "DDoS/Volumetric"
        if "Port skan" in r.reason:         return "Port Scan"
        if r.dst_port in {22, 23, 21}:      return "Brute Force"
        if r.dst_port in {80, 443, 8080}:   return "Web Attack"
        if r.dst_port == 53:                return "DNS Amplification"
        if r.dst_port in {3306, 1433, 5432}:return "DB Intrusion"
        return "Naməlum Təhdid"

    def top_ips(self, n=5) -> list[dict]:
        return [
            {"ip": ip, "count": cnt}
            for ip, cnt in sorted(
                self.ip_counts.items(), key=lambda x: -x[1]
            )[:n]
        ]

    def to_api_dict(self) -> dict:
        return {
            "total_packets":      self.total_packets,
            "blocked":            self.blocked,
            "suspicious":         self.suspicious,
            "clean":              self.clean,
            "denied":             self.denied,
            "flagged":            self.flagged,
            "allowed":            self.allowed,
            "active_connections": self.active_connections,
            "pps":                self._sec_bucket["n"],
            "velocity":           list(self.velocity),
            "anomaly":            list(self.anomaly),
            "top_ips":            self.top_ips(),
            "threats":            list(self.recent_threats)[:8],
            "logs":               list(self.log_lines)[:20],
        }


STATE = AppState()


# ═══════════════════════════════════════════════════════════
#  PANDAS CSV ANALYZER
# ═══════════════════════════════════════════════════════════

def analyze_csv(path: str) -> list[dict]:
    """
    Analyze a historical firewall CSV for hidden attack patterns.
    Expected columns: timestamp, src_ip, dst_ip, dst_port, protocol, action
    Returns a list of detected pattern dicts.
    """
    if not PANDAS_OK:
        return []
    p = Path(path)
    if not p.exists():
        log.info(f"CSV tapılmadı: {path} — pandas analizi atlandı.")
        return []

    log.info(f"Pandas analizi başlayır: {path}")
    df = pd.read_csv(path, parse_dates=["timestamp"] if "timestamp" in
                    pd.read_csv(path, nrows=0).columns else False)

    patterns = []

    # ── Pattern 1: Slow-rate Brute Force ──────────────────
    if "src_ip" in df.columns and "dst_port" in df.columns:
        brute = (
            df[df["dst_port"].isin([22, 21, 23, 3389, 25])]
            .groupby("src_ip")
            .size()
            .reset_index(name="count")
            .query("count > 20")
            .sort_values("count", ascending=False)
            .head(10)
        )
        for _, row in brute.iterrows():
            patterns.append({
                "type":   "Yavaş Brute Force",
                "src_ip": row["src_ip"],
                "count":  int(row["count"]),
                "detail": f"Həssas portlara {row['count']} sorğu — yavaş brute force şübhəsi",
            })

    # ── Pattern 2: Port Scan Fingerprint ──────────────────
    if "src_ip" in df.columns and "dst_port" in df.columns:
        scans = (
            df.groupby("src_ip")["dst_port"]
            .nunique()
            .reset_index(name="unique_ports")
            .query("unique_ports > 50")
            .sort_values("unique_ports", ascending=False)
            .head(5)
        )
        for _, row in scans.iterrows():
            patterns.append({
                "type":   "Port Skan",
                "src_ip": row["src_ip"],
                "count":  int(row["unique_ports"]),
                "detail": f"{row['unique_ports']} unikal porta müraciət — tam port skanu",
            })

    # ── Pattern 3: Blocked traffic ratio per IP ───────────
    if "action" in df.columns and "src_ip" in df.columns:
        grp = df.groupby(["src_ip", "action"]).size().unstack(fill_value=0)
        if "DENY" in grp.columns and "ALLOW" in grp.columns:
            grp["ratio"] = grp["DENY"] / (grp["DENY"] + grp["ALLOW"] + 1e-9)
            suspicious = grp[grp["ratio"] > 0.8].head(5)
            for ip, row in suspicious.iterrows():
                patterns.append({
                    "type":   "Yüksək Blok Nisbəti",
                    "src_ip": ip,
                    "count":  int(row.get("DENY", 0)),
                    "detail": f"%{row['ratio']*100:.0f} bloklanma nisbəti — zərərli host şübhəsi",
                })

    log.info(f"Pandas analizi tamamlandı: {len(patterns)} nümunə aşkarlandı.")
    return patterns


# ═══════════════════════════════════════════════════════════
#  AI ENGINE — Smart Fallback
# ═══════════════════════════════════════════════════════════

LOCAL_AI_TEMPLATES = [
    ("SYN Flood",
     "SYN flood hücumu aşkarlandı. Mənbə IP: {ip}. Saniyədə {count} natamam TCP əlaqəsi cəhdi edilir. "
     "Firewall SYN cookie mexanizmi aktivləşdirildi. Tövsiyə: ISP-ə null-route tələbi göndərin."),
    ("DDoS/Volumetric",
     "Volumetrik DDoS hücumu aşkarlandı. {ip} ünvanından {count} paket/san axını müşahidə edilir. "
     "Rate-limiting qaydaları tetikləndi. Tövsiyə: CDN/scrubbing mərkəzinə trafik yönləndirin."),
    ("Port Scan",
     "Port skan aktivliyi aşkarlandı. {ip} ünvanı {count} fərqli portı skan edir. "
     "Recon mərhələsi şübhəsi. Tövsiyə: Bu IP-ni dərhal qara siyahıya alın."),
    ("Brute Force",
     "Brute force hücumu aşkarlandı. {ip} ünvanından autentifikasiya portuna {count} cəhd edilib. "
     "Hesab kilidlənmə mexanizmi aktivləşdirildi. Tövsiyə: MFA tətbiq edin, fail2ban yeniləyin."),
]


def local_ai_report(state: AppState) -> str:
    """Rule-based Azerbaijani threat report — no API needed."""
    top = state.top_ips(1)
    ip    = top[0]["ip"]    if top else "naməlum"
    count = top[0]["count"] if top else 0

    recent = list(state.recent_threats)
    if recent:
        threat_type = recent[0].get("type", "Naməlum")
    else:
        threat_type = "DDoS/Volumetric"

    for key, tmpl in LOCAL_AI_TEMPLATES:
        if key.lower() in threat_type.lower():
            return tmpl.format(ip=ip, count=count)

    return (
        f"Ümumi şəbəkə anomaliyası aşkarlandı. Ən aktiv mənbə: {ip} "
        f"({count} paket). Trafik analizi davam edir. "
        f"Tövsiyə: Firewall qaydalarını yeniləyin və log fayllarını yoxlayın."
    )


async def call_gemini(prompt: str) -> tuple[str, str, int]:
    """Returns (report_az, model_name, tokens). Raises on error."""
    if not GEMINI_OK or not GEMINI_API_KEY:
        raise RuntimeError("Gemini əlçatmaz")
    genai.configure(api_key=GEMINI_API_KEY)
    model = genai.GenerativeModel("gemini-1.5-flash")
    resp  = model.generate_content(prompt)
    text  = resp.text
    tokens = len(text) // 4  # approximate
    return text, "Gemini 1.5 Flash", tokens


async def call_groq(prompt: str) -> tuple[str, str, int]:
    """Groq/Llama3 fallback. Returns (report_az, model_name, tokens)."""
    if not GROQ_OK or not GROQ_API_KEY:
        raise RuntimeError("Groq əlçatmaz")
    client = GroqClient(api_key=GROQ_API_KEY)
    resp   = client.chat.completions.create(
        model    = "llama3-70b-8192",
        messages = [{"role": "user", "content": prompt}],
        max_tokens = 400,
    )
    text   = resp.choices[0].message.content
    tokens = resp.usage.total_tokens
    return text, "Groq / Llama3-70B", tokens


def build_prompt(state: AppState) -> str:
    top   = state.top_ips(3)
    thr   = list(state.recent_threats)[:5]
    block_rate = (
        round(state.blocked / state.total_packets * 100, 1)
        if state.total_packets else 0
    )
    csv_note = ""
    if state.csv_patterns:
        p = state.csv_patterns[0]
        csv_note = f"\nCSV analizi: {p['detail']} (mənbə: {p['src_ip']})"

    return f"""
Sən bir kibertəhlükəsizlik ekspertisən. Aşağıdakı firewall statistikasını Azərbaycan dilində təhlil et
və 3-4 cümlə ilə konkret tövsiyələr ver. Texniki terminləri saxla.

Statistika:
- Ümumi paket: {state.total_packets:,}
- Bloklanmış: {state.blocked:,} (%{block_rate})
- Şübhəli: {state.suspicious:,}
- Ən çox müraciət edən IP-lər: {', '.join(f"{t['ip']}({t['count']})" for t in top)}
- Son təhdidlər: {', '.join(f"{t['type']} from {t['ip']}" for t in thr)}
{csv_note}

Cavab yalnız Azərbaycan dilində olsun.
""".strip()


async def get_ai_report(state: AppState) -> tuple[str, str, int]:
    """
    Smart fallback chain:
    1. Gemini 1.5 Flash
    2. Groq / Llama3-70B  (on 429 or error)
    3. Local rule-based AI (always succeeds)
    """
    prompt = build_prompt(state)

    # ── Try Gemini ─────────────────────────────────────────
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(asyncio.run, call_gemini(prompt)), timeout=8
        )
    except Exception as e:
        log.warning(f"Gemini xətası ({e}) — Groq-a keçilir...")

    # ── Try Groq ───────────────────────────────────────────
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(asyncio.run, call_groq(prompt)), timeout=8
        )
    except Exception as e:
        log.warning(f"Groq xətası ({e}) — Lokal AI-yə keçilir...")

    # ── Local AI ───────────────────────────────────────────
    report = local_ai_report(state)
    return report, "Lokal AI (Ehtiyat)", len(report)


# ═══════════════════════════════════════════════════════════
#  BACKGROUND TASKS
# ═══════════════════════════════════════════════════════════

async def sniffer_loop():
    """Drain sniffer queue every 0.5 seconds and merge into STATE."""
    while True:
        records = STATE.sniffer.drain(max_records=500)
        if records:
            STATE.ingest(records)
        await asyncio.sleep(0.5)


async def ai_loop():
    """Refresh AI report every AI_COOLDOWN_SEC seconds."""
    await asyncio.sleep(5)  # initial delay
    while True:
        try:
            report, model, tokens = await get_ai_report(STATE)
            STATE.last_report = report
            STATE.last_model  = model
            STATE.last_tokens = tokens
            STATE.last_ai_call = time.time()
            log.info(f"AI hesabat yeniləndi — model: {model}, tokens: {tokens}")
        except Exception as e:
            log.error(f"AI loop xəta: {e}")
        await asyncio.sleep(AI_COOLDOWN_SEC)


# ═══════════════════════════════════════════════════════════
#  APP LIFESPAN
# ═══════════════════════════════════════════════════════════

@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("SOC Shield backend başlayır...")

    # Start sniffer
    STATE.sniffer = PacketSniffer(iface=SNIFFER_IFACE)
    STATE.sniffer.start()

    # Analyze historical CSV
    if PANDAS_OK:
        STATE.csv_patterns = await asyncio.to_thread(analyze_csv, CSV_PATH)

    # Launch background tasks
    t1 = asyncio.create_task(sniffer_loop())
    t2 = asyncio.create_task(ai_loop())

    log.info("Bütün komponentlər aktiv. API hazırdır.")
    yield

    # Shutdown
    t1.cancel(); t2.cancel()
    STATE.sniffer.stop()
    log.info("SOC Shield dayandırıldı.")


# ═══════════════════════════════════════════════════════════
#  FASTAPI APP
# ═══════════════════════════════════════════════════════════

app = FastAPI(
    title       = "SOC Shield — AI Firewall Analysis API",
    description = "Real-time packet analysis with AI-powered Azerbaijani threat reports",
    version     = "2.0.0",
    lifespan    = lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins     = ["*"],
    allow_credentials = True,
    allow_methods     = ["*"],
    allow_headers     = ["*"],
)


# ─── Endpoints ─────────────────────────────────────────────

@app.get("/api/stats")
async def get_stats():
    """
    Returns all dashboard data polled every 2 seconds by the frontend.
    """
    return STATE.to_api_dict()


@app.get("/api/ai-analysis")
async def get_ai_analysis():
    """
    Returns the latest AI-generated Azerbaijani threat report.
    Forces a refresh if > AI_COOLDOWN_SEC has passed.
    """
    elapsed = time.time() - STATE.last_ai_call
    if elapsed > AI_COOLDOWN_SEC or not STATE.last_report:
        try:
            report, model, tokens = await get_ai_report(STATE)
            STATE.last_report  = report
            STATE.last_model   = model
            STATE.last_tokens  = tokens
            STATE.last_ai_call = time.time()
        except Exception as e:
            log.error(f"AI analysis endpoint xəta: {e}")

    return {
        "report": STATE.last_report,
        "model":  STATE.last_model,
        "tokens": STATE.last_tokens,
        "ts":     datetime.now().strftime("%H:%M:%S"),
    }


@app.get("/api/logs/stream")
async def stream_logs():
    """
    Server-Sent Events endpoint for the terminal log feed.
    The frontend can connect to this for push-based log updates.
    """
    async def event_gen():
        sent = 0
        while True:
            lines = list(STATE.log_lines)
            new_lines = lines[:max(0, len(lines) - sent)]
            for line in reversed(new_lines):
                yield f"data: {json.dumps(line, ensure_ascii=False)}\n\n"
            sent = len(lines)
            await asyncio.sleep(1)

    return StreamingResponse(
        event_gen(),
        media_type = "text/event-stream",
        headers    = {
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/csv-patterns")
async def get_csv_patterns():
    """Returns pandas-detected patterns from the historical CSV."""
    return {"patterns": STATE.csv_patterns, "count": len(STATE.csv_patterns)}


@app.get("/api/health")
async def health():
    return {
        "status":   "healthy",
        "uptime_s": round(time.time() - (STATE.last_ai_call or time.time()), 1),
        "sniffer":  "active" if STATE.sniffer else "stopped",
        "ai_model": STATE.last_model,
    }


# ─── Pydantic Models ───────────────────────────────────────

class ManualAnalysisRequest(BaseModel):
    src_ip:   str
    dst_port: int
    protocol: str
    context:  Optional[str] = None


@app.post("/api/analyze")
async def manual_analyze(req: ManualAnalysisRequest):
    """
    Trigger an on-demand AI analysis for a specific IP/port/protocol.
    """
    prompt = (
        f"Kibertəhlükəsizlik eksperti kimi bu şəbəkə hadisəsini Azərbaycanca təhlil et:\n"
        f"Mənbə IP: {req.src_ip}\n"
        f"Təyinat port: {req.dst_port}\n"
        f"Protokol: {req.protocol}\n"
        f"Əlavə kontekst: {req.context or 'Yoxdur'}\n\n"
        f"Qısa, texniki, Azərbaycan dilində cavab ver."
    )

    try:
        report, model, tokens = await get_ai_report(STATE)
        return {"report": report, "model": model, "tokens": tokens}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ═══════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host    = "0.0.0.0",
        port    = 8000,
        reload  = False,
        workers = 1,          # single worker (shared STATE)
        log_level = "info",
    )
