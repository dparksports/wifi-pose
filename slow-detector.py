#!/usr/bin/env python3
"""
Wi-Fi Pose-Sensing Detector
============================
Detects sustained high-rate streams of Null Data / QoS Null frames that are
characteristic of active CSI-based Wi-Fi sensing (pose tracking, presence
detection, etc.). Now includes advanced evasion detection for bursty, piggybacked,
and stealthy low-rate "time-lapse" sensing.

Usage:
    sudo python3 detector.py [--iface wlan0mon] [--threshold 500] [--window 1.0]
                              [--track AA:BB:CC:DD:EE:FF] [--dashboard]

Requires:
    - A wireless adapter in monitor mode (e.g. via airmon-ng).
    - Root / sudo privileges (raw socket capture).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Set, Tuple

from scapy.all import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeResp, RadioTap, sniff

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TYPE_MGMT = 0
TYPE_DATA = 2
SUBTYPE_BEACON = 8
SUBTYPE_PROBE_RESP = 5
SUBTYPE_NULL = 4
SUBTYPE_QOS_NULL = 12
SUBTYPE_QOS_DATA = 8

RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
GREEN = "\033[92m"
BOLD = "\033[1m"
RESET = "\033[0m"

MAC_LOG_FILE = "seen_macs.log"
CSV_LOG_FILE = "sensing_log.csv"


# ---------------------------------------------------------------------------
# Tracker
# ---------------------------------------------------------------------------

class StreamTracker:
    """Track per-link packet counts inside a sliding time window."""

    def __init__(
        self,
        window: float = 1.0,
        threshold: int = 500,
        track_macs: List[str] | None = None,
        csv_enabled: bool = False,
    ) -> None:
        self.window = window
        self.threshold = threshold
        self.track_macs: Set[str] = (
            {m.lower() for m in track_macs} if track_macs else set()
        )

        # Per-link timestamps: (src, dst, label) -> [epoch, ...]
        self._timestamps: Dict[Tuple[str, str, str], list] = defaultdict(list)
        self._alerted: Dict[Tuple[str, str, str], float] = {}

        # Evasion tracking
        self._microburst_timestamps: Dict[Tuple[str, str, str], list] = defaultdict(list)
        self._payload_sizes: Dict[Tuple[str, str, str], list] = defaultdict(list)
        
        # New Time-Lapse Evasion tracking
        self._last_pkt_time: Dict[Tuple[str, str, str], float] = {}
        self._iat_history: Dict[Tuple[str, str, str], list] = defaultdict(list)

        # --- data exposed to the dashboard / logs ---
        self.lock = threading.RLock()
        self.seen_macs: Dict[str, dict] = {}           # mac -> {first, last, count}
        self.networks: Dict[str, dict] = {}             # bssid -> {ssid, rssi, channel, last}
        self.rate_history: list = []                     # [{t, links: {key: pps}}]
        self.type_count_history: list = []               # [{t, null, qos_null, qos_data}]
        self.alerts: list = []                           # recent alert dicts
        self.excluded_macs: Set[str] = set()               # BSSIDs to ignore
        self._rate_snapshot_ts: float = 0.0

        # Suspicious pairs: (src, dst) -> {first_seen, last_seen, count}
        self.suspicious_pairs: Dict[Tuple[str, str], dict] = {}
        self._suspicious_min_seconds = 3   # must be seen for >= N seconds
        self._suspicious_min_pps = 0.1     # at >= N pkt/s (catches 1 frame per 10s)

        # CSV logging
        self._csv_enabled = csv_enabled
        self._csv_file = None
        self._csv_writer = None
        if csv_enabled:
            self._csv_file = open(CSV_LOG_FILE, "a", newline="")
            self._csv_writer = csv.writer(self._csv_file)
            if os.path.getsize(CSV_LOG_FILE) == 0:
                self._csv_writer.writerow([
                    "timestamp", "src", "dst", "frame_type",
                    "rssi", "channel", "pkt_per_sec",
                ])

        # Rolling per-second counters for frame types
        self._type_window: Dict[str, list] = {
            "Null Data": [], "QoS Null": [], "QoS Data": [],
        }

    # ---- helpers ----------------------------------------------------------

    @staticmethod
    def _subtype_label(subtype: int) -> str | None:
        if subtype == SUBTYPE_NULL:
            return "Null Data"
        if subtype == SUBTYPE_QOS_NULL:
            return "QoS Null"
        if subtype == SUBTYPE_QOS_DATA:
            return "QoS Data"
        return None

    def _prune(self, key: Tuple[str, str, str], now: float) -> None:
        cutoff = now - self.window
        ts = self._timestamps[key]
        while ts and ts[0] < cutoff:
            ts.pop(0)

    @staticmethod
    def _extract_rssi(pkt) -> int | None:
        """Pull dBm signal from RadioTap header, if present."""
        if pkt.haslayer(RadioTap):
            rt = pkt.getlayer(RadioTap)
            sig = getattr(rt, "dBm_AntSignal", None)
            if sig is not None:
                return int(sig)
        return None

    # ---- SSID / network tracking ------------------------------------------

    def _record_network(self, pkt, dot11, now: float) -> None:
        """Extract SSID and RSSI from Beacon / Probe Response frames."""
        if dot11.type != TYPE_MGMT:
            return
        if dot11.subtype not in (SUBTYPE_BEACON, SUBTYPE_PROBE_RESP):
            return

        bssid = (dot11.addr3 or dot11.addr2 or "").lower()
        if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
            return

        # SSID from Dot11Elt
        ssid = ""
        elt = pkt.getlayer(Dot11Elt)
        while elt:
            if elt.ID == 0:  # SSID parameter set
                try:
                    ssid = elt.info.decode("utf-8", errors="replace")
                except Exception:
                    ssid = ""
                break
            elt = elt.payload.getlayer(Dot11Elt)

        rssi = self._extract_rssi(pkt)

        # Channel from Dot11Elt ID 3 (DS Parameter Set)
        channel = None
        elt = pkt.getlayer(Dot11Elt)
        while elt:
            if elt.ID == 3 and elt.info:
                channel = int(elt.info[0])
                break
            elt = elt.payload.getlayer(Dot11Elt)

        with self.lock:
            existing = self.networks.get(bssid) 
            if existing:
                if ssid:
                    existing["ssid"] = ssid
                if rssi is not None:
                    existing["rssi"] = rssi
                if channel is not None:
                    existing["channel"] = channel
                existing["last"] = now
            else:
                self.networks[bssid] = {
                    "ssid": ssid or "(hidden)",
                    "rssi": rssi,
                    "channel": channel,
                    "last": now,
                }

    # ---- MAC tracking -----------------------------------------------------

    def _record_mac(self, mac: str, now: float,
                     rssi: int | None = None, channel: int | None = None) -> None:
        with self.lock:
            if mac in self.seen_macs:
                self.seen_macs[mac]["last"] = now
                self.seen_macs[mac]["count"] += 1
                if rssi is not None:
                    self.seen_macs[mac]["rssi"] = rssi
                if channel is not None:
                    self.seen_macs[mac]["channel"] = channel
            else:
                self.seen_macs[mac] = {
                    "first": now, "last": now, "count": 1,
                    "rssi": rssi, "channel": channel,
                }

    # ---- main ingest ------------------------------------------------------

    def ingest(self, pkt) -> None:
        if not pkt.haslayer(Dot11):
            return

        dot11 = pkt.getlayer(Dot11)
        src = (dot11.addr2 or "").lower()
        dst = (dot11.addr1 or "").lower()

        now = time.time()
        rssi = self._extract_rssi(pkt)

        # Try to get channel from RadioTap
        rt_channel = None
        if pkt.haslayer(RadioTap):
            freq = getattr(pkt.getlayer(RadioTap), "ChannelFrequency", None)
            if freq and freq > 0:
                if 2412 <= freq <= 2484:
                    rt_channel = (freq - 2407) // 5 if freq < 2484 else 14
                elif 5180 <= freq <= 5825:
                    rt_channel = (freq - 5000) // 5

        # Record ALL MACs we see (with signal & channel)
        if src and src != "ff:ff:ff:ff:ff:ff":
            self._record_mac(src, now, rssi=rssi, channel=rt_channel)
        if dst and dst != "ff:ff:ff:ff:ff:ff":
            self._record_mac(dst, now, channel=rt_channel)  # dst has no rssi

        # Record SSID / RSSI from management frames
        self._record_network(pkt, dot11, now)

        # Snapshot current rates once per second for the dashboard
        if now - self._rate_snapshot_ts >= 1.0:
            self._take_rate_snapshot(now)

        # Only analyse Data-type frames for sensing detection
        if dot11.type != TYPE_DATA:
            return

        label = self._subtype_label(dot11.subtype)
        if label is None:
            return

        # Record into per-type window for the chart
        self._type_window[label].append(now)

        # ---- CSV logging (runs for ALL devices, before --track filter) ----
        if self._csv_writer:
            csv_key = (src, dst, label)
            self._timestamps[csv_key].append(now)
            self._prune(csv_key, now)
            csv_pps = len(self._timestamps[csv_key]) / self.window
            self._csv_writer.writerow([
                datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f"),
                src, dst, label, rssi, rt_channel, round(csv_pps, 1),
            ])
            self._csv_file.flush()

        # ---- Suspicious pairs (runs for ALL devices, before --track) ----
        if label in ("Null Data", "QoS Null", "QoS Data"):
            pair = (src, dst)
            with self.lock:
                if pair not in self.suspicious_pairs:
                    self.suspicious_pairs[pair] = {
                        "first": now, "last": now, "count": 1,
                        "type": label, "peak_pps": 0.0,
                    }
                else:
                    sp = self.suspicious_pairs[pair]
                    sp["last"] = now
                    sp["count"] += 1

        # Skip excluded networks
        if src in self.excluded_macs or dst in self.excluded_macs:
            return

        # If --track is set, only count frames involving tracked MACs
        if self.track_macs:
            if src not in self.track_macs and dst not in self.track_macs:
                return

        key = (src, dst, label)
        if key not in self._timestamps:
            self._timestamps[key] = []
        if not self._csv_writer:  # timestamps already updated above when csv is on
            self._timestamps[key].append(now)
            self._prune(key, now)

        pps = len(self._timestamps[key]) / self.window

        # Update peak pps for suspicious pairs
        pair = (src, dst)
        with self.lock:
            if pair in self.suspicious_pairs:
                self.suspicious_pairs[pair]["peak_pps"] = max(
                    self.suspicious_pairs[pair]["peak_pps"], pps)

        if pps >= self.threshold:
            self._alert(key, pps, now)

        # ---- Advanced Evasion Detection ----
        
        # 1. Micro-burst Detection (Evasion 2)
        self._microburst_timestamps[key].append(now)
        while self._microburst_timestamps[key] and self._microburst_timestamps[key][0] < now - 1.0:
            self._microburst_timestamps[key].pop(0)
            
        mb_rate = len(self._microburst_timestamps[key])
        if mb_rate > 100:  
            self._alert(key, mb_rate, now, evasion_type="Micro-burst Sensing")

        # 2. Uniform Payload Size (Piggybacking - Evasion 1)
        self._payload_sizes[key].append(len(pkt))
        if len(self._payload_sizes[key]) > 50:
            self._payload_sizes[key].pop(0)
            
        if pps > 20 and len(self._payload_sizes[key]) == 50:
            sizes = self._payload_sizes[key]
            most_common = max(set(sizes), key=sizes.count)
            if sizes.count(most_common) >= 47:
                self._alert(key, pps, now, evasion_type=f"Uniform Payload Piggybacking ({most_common}B)")

        # 3. Periodic Low-Rate "Drip" Detection (Time-Lapse Sensing)
        last_t = self._last_pkt_time.get(key)
        if last_t is not None:
            iat = now - last_t
            if iat > 1.0:  # Only evaluate slow packets
                self._iat_history[key].append(iat)
                if len(self._iat_history[key]) > 20:
                    self._iat_history[key].pop(0)
                
                if len(self._iat_history[key]) >= 10:
                    iats = self._iat_history[key]
                    mean_iat = sum(iats) / len(iats)
                    
                    if mean_iat >= 2.0:  # Slow enough to be stealthy
                        variance = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
                        
                        # High precision (variance near 0) indicates mechanical behavior
                        if variance < 0.05:
                            effective_rate = 1.0 / mean_iat
                            self._alert(
                                key, 
                                effective_rate, 
                                now, 
                                evasion_type=f"Robotic Periodic Drip ({mean_iat:.1f}s interval)"
                            )
                            self._iat_history[key].clear()

        # Update last packet time for IAT calculation
        self._last_pkt_time[key] = now

    def _take_rate_snapshot(self, now: float) -> None:
        self._rate_snapshot_ts = now

        # Per-link rates
        links = {}
        for k, ts_list in self._timestamps.items():
            if ts_list:
                rate = len(ts_list) / self.window
                if rate >= 1:
                    links[f"{k[0]} → {k[1]} ({k[2]})"] = round(rate, 1)

        # Per-type global counts (prune to 1-second window)
        cutoff = now - 1.0
        type_counts = {}
        for label, ts_list in self._type_window.items():
            while ts_list and ts_list[0] < cutoff:
                ts_list.pop(0)
            type_counts[label] = len(ts_list)

        with self.lock:
            self.rate_history.append({"t": now, "links": links})
            if len(self.rate_history) > 120:
                self.rate_history.pop(0)

            self.type_count_history.append({
                "t": now,
                "Null Data": type_counts.get("Null Data", 0),
                "QoS Null": type_counts.get("QoS Null", 0),
                "QoS Data": type_counts.get("QoS Data", 0),
            })
            if len(self.type_count_history) > 120:
                self.type_count_history.pop(0)

    def _alert(self, key: Tuple[str, str, str], pps: float, now: float, evasion_type: str = None) -> None:
        last = self._alerted.get(key, 0.0)
        if now - last < 1.0:
            return
        self._alerted[key] = now

        src, dst, label = key
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        alert_obj = {
            "time": ts, "src": src, "dst": dst,
            "type": label if not evasion_type else f"{label} (Evasion)", 
            "rate": round(pps, 2) if pps < 1 else round(pps),
            "evasion": evasion_type
        }
        with self.lock:
            self.alerts.append(alert_obj)
            if len(self.alerts) > 200:
                self.alerts.pop(0)

        # Append alert to a permanent log file for analysis later
        try:
            with open("sensing_alerts.jsonl", "a") as f:
                f.write(json.dumps(alert_obj) + "\n")
        except Exception as e:
            pass

        alert_title = "Potential Active Sensing Stream detected!"
        if evasion_type:
            alert_title = f"EVASIVE Sensing Detected: {evasion_type}!"

        print(
            f"{RED}{BOLD}⚠  ALERT  ⚠{RESET}  "
            f"{CYAN}[{ts}]{RESET}  "
            f"{alert_title}\n"
            f"   {YELLOW}Source:{RESET}      {src}\n"
            f"   {YELLOW}Destination:{RESET} {dst}\n"
            f"   {YELLOW}Frame type:{RESET}  {label}\n"
            f"   {YELLOW}Rate:{RESET}        {GREEN}{pps:.2f} pkt/s{RESET}\n"
        )

    def flush_mac_log(self, path: str) -> None:
        with self.lock:
            macs = dict(self.seen_macs)
            nets = dict(self.networks)
        with open(path, "w") as f:
            f.write(f"# MAC addresses seen — {datetime.now().isoformat()}\n")
            f.write(f"# {'MAC':<20} {'Packets':>10}  {'Signal':>10}  {'CH':>4}  {'SSID':<24}  {'First':>10}  {'Last':>10}\n")
            for mac, info in sorted(macs.items(), key=lambda x: -x[1]["count"]):
                first = datetime.fromtimestamp(info["first"]).strftime("%H:%M:%S")
                last = datetime.fromtimestamp(info["last"]).strftime("%H:%M:%S")
                rssi = info.get("rssi")
                sig = f"{rssi} dBm" if rssi is not None else "—"
                ch = info.get("channel")
                ch_str = str(ch) if ch is not None else "—"
                # Look up SSID if this MAC is a known BSSID
                ssid = nets.get(mac, {}).get("ssid", "")
                f.write(f"  {mac:<20} {info['count']:>10}  {sig:>10}  {ch_str:>4}  {ssid:<24}  {first:>10}  {last:>10}\n")


# ---------------------------------------------------------------------------
# Dashboard HTML
# ---------------------------------------------------------------------------

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Wi-Fi Sensing Detector — Live Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4"></script>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    font-family: 'SF Mono', 'Fira Code', 'Consolas', monospace;
    background: #0d1117; color: #c9d1d9;
  }
  header {
    background: linear-gradient(135deg, #161b22, #1a1e2e);
    padding: 20px 32px; border-bottom: 1px solid #30363d;
  }
  header h1 { font-size: 20px; color: #58a6ff; }
  header p  { font-size: 12px; color: #8b949e; margin-top: 4px; }
  .grid {
    display: grid; grid-template-columns: 1fr 1fr;
    gap: 16px; padding: 24px;
  }
  .card {
    background: #161b22; border: 1px solid #30363d;
    border-radius: 8px; padding: 20px;
  }
  .card h2 { font-size: 14px; color: #58a6ff; margin-bottom: 12px; }
  .full { grid-column: 1 / -1; }
  canvas { width: 100% !important; }
  .scroll-box {
    max-height: 280px; overflow-y: auto; font-size: 12px;
    line-height: 1.7;
  }
  .alert-line { color: #f85149; }
  .alert-line .ts { color: #58a6ff; }
  .alert-line .rate { color: #3fb950; font-weight: bold; }
  .mac-row, .net-row {
    display: flex; justify-content: space-between; align-items: center;
    padding: 3px 0; border-bottom: 1px solid #21262d; font-size: 12px;
  }
  .mac-addr { color: #d2a8ff; }
  .mac-count { color: #3fb950; }
  .net-ssid { color: #ffa657; font-weight: bold; min-width: 120px; }
  .net-bssid { color: #8b949e; font-size: 11px; }
  .net-rssi { color: #3fb950; min-width: 55px; text-align: right; }
  .net-ch { color: #79c0ff; min-width: 40px; text-align: right; }
  .rssi-bar { background: #21262d; border-radius: 3px; width: 60px; height: 8px; display: inline-block; vertical-align: middle; margin-left: 6px; }
  .rssi-fill { height: 100%; border-radius: 3px; }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <h1>⚡ Wi-Fi Pose-Sensing Detector</h1>
  <p>Live packet-rate monitoring &amp; alert feed</p>
  <div id="trackBanner" style="display:none; margin-top:10px; padding:8px 12px; background:#1a3a2a; border:1px solid #3fb950; border-radius:6px; font-size:13px; color:#3fb950;"></div>
</header>

<div class="grid">
  <div class="card full">
    <h2>📈 Per-Link Packet Rate (pkt/s)</h2>
    <canvas id="rateChart" height="70"></canvas>
  </div>

  <div class="card full">
    <h2>📊 Frame Type Counts (per second)</h2>
    <canvas id="typeChart" height="70"></canvas>
  </div>

  <div class="card">
    <h2>📡 Wi-Fi Networks <span id="netCount" style="color:#8b949e; font-weight:normal"></span></h2>
    <div class="scroll-box" id="netList">Scanning …</div>
  </div>

  <div class="card">
    <h2>🚨 Alerts</h2>
    <div class="scroll-box" id="alerts">No alerts yet …</div>
  </div>

  <div class="card full">
    <h2>🔎 Suspicious Pairs <span id="suspCount" style="color:#8b949e; font-weight:normal"></span></h2>
    <div class="scroll-box" id="suspList">None detected yet …</div>
  </div>

  <div class="card full">
    <h2>🔍 All MACs Seen <span id="macCount" style="color:#8b949e; font-weight:normal"></span></h2>
    <div class="scroll-box" id="macList">Listening …</div>
  </div>
</div>

<script>
/* ── helpers ─────────────────────────────────────────── */
function fmtTime(epoch) {
  return new Date(epoch * 1000).toLocaleTimeString();
}

const LINK_COLORS = [
  '#58a6ff','#f85149','#3fb950','#d2a8ff','#f0883e',
  '#79c0ff','#ff7b72','#56d364','#bc8cff','#ffa657',
];
const TYPE_COLORS = { 'Null Data': '#f85149', 'QoS Null': '#d2a8ff', 'QoS Data': '#58a6ff' };

function rssiPercent(rssi) {
  if (rssi == null) return 0;
  // -30 dBm = best, -90 dBm = worst
  return Math.max(0, Math.min(100, ((rssi + 90) / 60) * 100));
}
function rssiColor(rssi) {
  const p = rssiPercent(rssi);
  if (p > 66) return '#3fb950';
  if (p > 33) return '#ffa657';
  return '#f85149';
}

/* ── Chart 1: per-link rates ────────────────────────── */
const rateCtx = document.getElementById('rateChart').getContext('2d');
const rateChart = new Chart(rateCtx, {
  type: 'line', data: { labels: [], datasets: [] },
  options: {
    animation: false, responsive: true,
    interaction: { mode: 'nearest', intersect: false },
    scales: {
      x: { ticks: { color: '#8b949e', maxTicksLimit: 12 }, grid: { color: '#21262d' } },
      y: { beginAtZero: true, ticks: { color: '#8b949e' }, grid: { color: '#21262d' },
           title: { display: true, text: 'pkt/s', color: '#8b949e' } },
    },
    plugins: { legend: { labels: { color: '#c9d1d9', font: { size: 10 } } } },
  },
});
const knownLinks = {};
let linkColorIdx = 0;

/* ── Chart 2: frame type counts ─────────────────────── */
const typeCtx = document.getElementById('typeChart').getContext('2d');
const typeChart = new Chart(typeCtx, {
  type: 'line',
  data: {
    labels: [],
    datasets: [
      { label: 'Null Data',  data: [], borderColor: TYPE_COLORS['Null Data'],  backgroundColor: TYPE_COLORS['Null Data']+'22',  borderWidth: 2, pointRadius: 0, fill: true, tension: 0.3 },
      { label: 'QoS Null',   data: [], borderColor: TYPE_COLORS['QoS Null'],   backgroundColor: TYPE_COLORS['QoS Null']+'22',   borderWidth: 2, pointRadius: 0, fill: true, tension: 0.3 },
      { label: 'QoS Data',   data: [], borderColor: TYPE_COLORS['QoS Data'],   backgroundColor: TYPE_COLORS['QoS Data']+'22',   borderWidth: 2, pointRadius: 0, fill: true, tension: 0.3 },
    ],
  },
  options: {
    animation: false, responsive: true,
    interaction: { mode: 'nearest', intersect: false },
    scales: {
      x: { ticks: { color: '#8b949e', maxTicksLimit: 12 }, grid: { color: '#21262d' } },
      y: { beginAtZero: true, ticks: { color: '#8b949e' }, grid: { color: '#21262d' },
           title: { display: true, text: 'count / sec', color: '#8b949e' } },
    },
    plugins: { legend: { labels: { color: '#c9d1d9', font: { size: 10 } } } },
  },
});

/* ── polling ─────────────────────────────────────────── */
function poll() {
  fetch('/api/data').then(r => r.json()).then(data => {

    /* ── tracked MAC banner ── */
    const tracked = data.tracked || [];
    const banner = document.getElementById('trackBanner');
    if (tracked.length) {
      banner.style.display = 'block';
      banner.innerHTML = '🎯 Tracking: ' + tracked.map(m => '<b>' + m + '</b>').join(', ');
    } else {
      banner.style.display = 'none';
    }

    /* ── rate chart ── */
    const rh = data.rate_history || [];
    const labels1 = rh.map(h => fmtTime(h.t));
    const allKeys = new Set();
    rh.forEach(h => Object.keys(h.links).forEach(k => allKeys.add(k)));
    allKeys.forEach(k => {
      if (!(k in knownLinks)) knownLinks[k] = LINK_COLORS[linkColorIdx++ % LINK_COLORS.length];
    });
    rateChart.data.labels = labels1;
    rateChart.data.datasets = [...allKeys].map(k => ({
      label: k,
      data: rh.map(h => h.links[k] || 0),
      borderColor: knownLinks[k], backgroundColor: knownLinks[k]+'22',
      borderWidth: 1.5, pointRadius: 0, fill: true, tension: 0.3,
    }));
    rateChart.update();

    /* ── type chart ── */
    const th = data.type_counts || [];
    typeChart.data.labels = th.map(h => fmtTime(h.t));
    typeChart.data.datasets[0].data = th.map(h => h['Null Data']  || 0);
    typeChart.data.datasets[1].data = th.map(h => h['QoS Null']   || 0);
    typeChart.data.datasets[2].data = th.map(h => h['QoS Data']   || 0);
    typeChart.update();

    /* ── networks ── */
    const nets = data.networks || {};
    const netEntries = Object.entries(nets).sort((a,b) => (a[1].ssid||'').localeCompare(b[1].ssid||''));
    document.getElementById('netCount').textContent = `(${netEntries.length})`;
    const netDiv = document.getElementById('netList');
    const excluded = data.excluded || [];
    if (netEntries.length) {
      netDiv.innerHTML = netEntries.map(([bssid, n]) => {
        const pct = rssiPercent(n.rssi);
        const col = rssiColor(n.rssi);
        const rssiTxt = n.rssi != null ? `${n.rssi} dBm` : '—';
        const chTxt = n.channel != null ? `CH ${n.channel}` : '';
        const isExcluded = excluded.includes(bssid);
        const chk = isExcluded ? '' : 'checked';
        const dim = isExcluded ? 'opacity:0.4' : '';
        return `<div class="net-row" style="${dim}">
          <input type="checkbox" ${chk} data-bssid="${bssid}"
                 onchange="toggleNet(this)" style="margin-right:8px;cursor:pointer;accent-color:#58a6ff">
          <span class="net-ssid">${n.ssid || '(hidden)'}</span>
          <span class="net-bssid">${bssid}</span>
          <span class="net-ch">${chTxt}</span>
          <span class="net-rssi">${rssiTxt}
            <span class="rssi-bar"><span class="rssi-fill" style="width:${pct}%;background:${col}"></span></span>
          </span>
        </div>`;
      }).join('');
    }

    /* ── alerts ── */
    const alertDiv = document.getElementById('alerts');
    const alerts = data.alerts || [];
    if (alerts.length) {
      alertDiv.innerHTML = alerts.slice(-50).reverse().map(a =>
        `<div class="alert-line"><span class="ts">[${a.time}]</span> `
        + `${a.src} → ${a.dst} | ${a.type} | <span class="rate">${a.rate} pkt/s</span></div>`
      ).join('');
    }

    /* ── suspicious pairs ── */
    const susp = data.suspicious_pairs || [];
    const suspDiv = document.getElementById('suspList');
    document.getElementById('suspCount').textContent = `(${susp.length})`;
    if (susp.length) {
      suspDiv.innerHTML = susp.map(s => {
        const dur = Math.round(s.duration);
        return `<div class="alert-line" style="color:#ffa657">
          <span class="ts">[${dur}s]</span>
          <span class="mac-addr">${s.src}</span> → <span class="mac-addr">${s.dst}</span>
          | ${s.type} | peak <span class="rate">${s.peak_pps} pkt/s</span>
          | ${s.count} frames
        </div>`;
      }).join('');
    } else {
      suspDiv.innerHTML = 'None detected yet …';
    }

    /* ── mac list ── */
    const macDiv = document.getElementById('macList');
    const macs = data.macs || {};
    const macEntries = Object.entries(macs).sort((a,b) => b[1].count - a[1].count);
    document.getElementById('macCount').textContent = `(${macEntries.length})`;
    if (macEntries.length) {
      macDiv.innerHTML = macEntries.map(([mac, info]) => {
        const sig = info.rssi != null ? `${info.rssi} dBm` : '';
        const pct = rssiPercent(info.rssi);
        const col = rssiColor(info.rssi);
        const ch = info.channel != null ? `CH ${info.channel}` : '';
        const ssid = (nets[mac] && nets[mac].ssid) ? nets[mac].ssid : '';
        const sigBar = info.rssi != null
          ? `<span class="rssi-bar"><span class="rssi-fill" style="width:${pct}%;background:${col}"></span></span>`
          : '';
        const isTracked = tracked.includes(mac);
        const rowStyle = isTracked ? 'background:#1a3a2a;border-left:3px solid #3fb950;padding-left:8px' : '';
        const macStyle = isTracked ? 'color:#3fb950;font-weight:bold' : 'color:#d2a8ff';
        return `<div class="mac-row" style="${rowStyle}">
          <span style="${macStyle}">${mac}${isTracked ? ' 🎯' : ''}</span>
          <span style="color:#ffa657;min-width:100px">${ssid}</span>
          <span class="net-ch" style="min-width:50px">${ch}</span>
          <span class="net-rssi" style="min-width:90px">${sig} ${sigBar}</span>
          <span class="mac-count">${info.count} pkts</span>
        </div>`;
      }).join('');
    }
  }).catch(() => {});
}

function toggleNet(el) {
  const bssid = el.getAttribute('data-bssid');
  const action = el.checked ? 'include' : 'exclude';
  fetch('/api/exclude', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({bssid, action})
  });
}

setInterval(poll, 1000);
poll();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Dashboard HTTP server
# ---------------------------------------------------------------------------

class DashboardHandler(BaseHTTPRequestHandler):
    tracker: StreamTracker

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/" or self.path == "/index.html":
            self._send(200, "text/html", DASHBOARD_HTML.encode())
        elif self.path == "/api/data":
            now = time.time()
            with self.tracker.lock:
                # Build suspicious pairs list (sustained > N seconds)
                sp_list = []
                for (s, d), info in self.tracker.suspicious_pairs.items():
                    dur = info["last"] - info["first"]
                    if dur >= self.tracker._suspicious_min_seconds:
                        sp_list.append({
                            "src": s, "dst": d, "type": info["type"],
                            "duration": round(dur, 1),
                            "count": info["count"],
                            "peak_pps": round(info["peak_pps"], 1),
                        })
                sp_list.sort(key=lambda x: -x["duration"])

                payload = {
                    "rate_history": list(self.tracker.rate_history),
                    "type_counts": list(self.tracker.type_count_history),
                    "alerts": list(self.tracker.alerts),
                    "macs": {k: v for k, v in self.tracker.seen_macs.items()},
                    "networks": {k: v for k, v in self.tracker.networks.items()},
                    "excluded": list(self.tracker.excluded_macs),
                    "tracked": list(self.tracker.track_macs),
                    "suspicious_pairs": sp_list,
                }
            self._send(200, "application/json", json.dumps(payload).encode())
        else:
            self._send(404, "text/plain", b"Not found")

    def do_POST(self):
        if self.path == "/api/exclude":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length)) if length else {}
            bssid = body.get("bssid", "").lower()
            action = body.get("action", "exclude")
            if bssid:
                with self.tracker.lock:
                    if action == "exclude":
                        self.tracker.excluded_macs.add(bssid)
                    else:
                        self.tracker.excluded_macs.discard(bssid)
            self._send(200, "application/json", b'{"ok":true}')
        else:
            self._send(404, "text/plain", b"Not found")

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)


def start_dashboard(tracker: StreamTracker, port: int = 8888) -> None:
    class Handler(DashboardHandler):
        pass
    Handler.tracker = tracker
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()


# ---------------------------------------------------------------------------
# Scapy callback & main
# ---------------------------------------------------------------------------

def _make_callback(tracker: StreamTracker):
    total = {"n": 0, "last_print": 0.0, "last_flush": 0.0}

    def _cb(pkt):
        tracker.ingest(pkt)
        total["n"] += 1
        now = time.time()
        if now - total["last_print"] >= 5.0:
            total["last_print"] = now
            ts = datetime.now().strftime("%H:%M:%S")
            n_macs = len(tracker.seen_macs)
            n_nets = len(tracker.networks)
            print(
                f"  {CYAN}[{ts}]{RESET}  "
                f"{total['n']} frames | {n_macs} MACs | {n_nets} networks",
                end="\r",
            )
        if now - total["last_flush"] >= 10.0:
            total["last_flush"] = now
            tracker.flush_mac_log(MAC_LOG_FILE)

    return _cb


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Detect CSI-based active Wi-Fi pose-sensing streams.",
    )
    parser.add_argument(
        "--iface", "-i", default="wlan0mon",
        help="Monitor-mode wireless interface (default: wlan0mon)",
    )
    parser.add_argument(
        "--threshold", "-t", type=int, default=500,
        help="Packets-per-second threshold to trigger an alert (default: 500)",
    )
    parser.add_argument(
        "--window", "-w", type=float, default=1.0,
        help="Sliding window size in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--track", action="append", default=[],
        metavar="MAC",
        help="Only analyse frames involving this MAC (repeatable). "
             "Example: --track 26:4c:ab:4e:fb:25",
    )
    parser.add_argument(
        "--dashboard", "-d", action="store_true",
        help="Launch a live web dashboard on http://localhost:8888",
    )
    parser.add_argument(
        "--dashboard-port", type=int, default=8888,
        help="Port for the web dashboard (default: 8888)",
    )
    parser.add_argument(
        "--csv", action="store_true",
        help="Log all sensing frames to sensing_log.csv",
    )
    args = parser.parse_args()

    tracker = StreamTracker(
        window=args.window,
        threshold=args.threshold,
        track_macs=args.track if args.track else None,
        csv_enabled=args.csv,
    )

    print(f"\n{BOLD}Wi-Fi Pose-Sensing Detector{RESET}")
    print(f"{'─' * 50}")
    print(f"  Interface : {args.iface}")
    print(f"  Threshold : {args.threshold} pkt/s")
    print(f"  Window    : {args.window} s")
    if args.track:
        for m in args.track:
            print(f"  Tracking  : {m}")
    print(f"  MAC log   : {os.path.abspath(MAC_LOG_FILE)}")
    if args.csv:
        print(f"  CSV log   : {GREEN}{os.path.abspath(CSV_LOG_FILE)}{RESET}")
    if args.dashboard:
        start_dashboard(tracker, args.dashboard_port)
        print(f"  Dashboard : {GREEN}http://localhost:{args.dashboard_port}{RESET}")
    print(f"{'─' * 50}")
    print(f"  Sniffing … press {BOLD}Ctrl+C{RESET} to stop.\n")

    try:
        sniff(
            iface=args.iface,
            prn=_make_callback(tracker),
            store=False,
            monitor=True,
        )
    except KeyboardInterrupt:
        tracker.flush_mac_log(MAC_LOG_FILE)
        print(f"\n{GREEN}Stopped.{RESET}  MAC log saved → {MAC_LOG_FILE}")
    except PermissionError:
        print(
            f"\n{RED}Permission denied.{RESET}  "
            "Run with sudo:  sudo python3 detector.py"
        )
        sys.exit(1)


if __name__ == "__main__":
    main()