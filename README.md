# Wi-Fi Pose-Sensing Detector

Detect **active Wi-Fi pose sensing** (CSI-based sensing) in your physical
environment.  Active sensing systems flood the airspace with hundreds or
thousands of Null Data / QoS Null frames per second so a receiver can extract
Channel State Information (CSI) and infer human pose, presence, or gestures.

This tool sniffs raw 802.11 frames, tracks the packet rate per source →
destination link, and raises a real-time alert when the rate exceeds a
configurable threshold (default **500 pkt/s**).

---

## Prerequisites

| Requirement | Notes |
|---|---|
| **Ubuntu / Debian Linux** | Tested on Ubuntu 22.04+ |
| **Python ≥ 3.10** | Ships with Ubuntu 22.04+ |
| **A monitor-mode-capable Wi-Fi adapter** | e.g. Alfa AWUS036ACH, TP-Link TL-WN722N v1 |
| **aircrack-ng** suite | For `airmon-ng` |

Install system packages:

```bash
sudo apt update
sudo apt install -y aircrack-ng python3-pip python3-venv
```

---

## 1 — Put your adapter into Monitor Mode

```bash
# 1. Identify your wireless interface
sudo airmon-ng

# 2. Kill processes that may interfere
sudo airmon-ng check kill

# 3. Start monitor mode  (replace wlan0 with your interface name)
sudo airmon-ng start wlan0
```

After this you should have a new interface called **wlan0mon** (or similar).
Verify with:

```bash
iwconfig wlan0mon
```

You should see `Mode:Monitor` in the output.

---

## 2 — Install Python dependencies

```bash
cd /home/scp/mysensing
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## 3 — Run the detector

```bash
sudo .venv/bin/python3 detector.py --iface wlan0mon
```

### Command-line options

| Flag | Default | Description |
|---|---|---|
| `--iface`, `-i` | `wlan0mon` | Monitor-mode interface to sniff on |
| `--threshold`, `-t` | `500` | Packets/sec to trigger an alert |
| `--window`, `-w` | `1.0` | Sliding window size in seconds |

**Example** — alert at 300 pkt/s with a 2-second window:

```bash
sudo .venv/bin/python3 detector.py -i wlan0mon -t 300 -w 2.0
```

---

## 4 — Reading the output

While running you will see a periodic capture counter.  When a sustained
high-rate stream is detected you will see an alert like:

```
⚠  ALERT  ⚠  [2026-03-17 22:30:01]  Potential Active Sensing Stream detected!
   Source:      aa:bb:cc:dd:ee:ff
   Destination: 11:22:33:44:55:66
   Frame type:  Null Data
   Rate:        742 pkt/s
```

Press **Ctrl+C** to stop.

---

## 5 — Restore normal Wi-Fi

```bash
sudo airmon-ng stop wlan0mon
sudo systemctl restart NetworkManager
```

---

## How it works

1. **Sniff** raw 802.11 frames via scapy in monitor mode.
2. **Filter** for Data-type frames with subtypes Null Data (4), QoS Null (12),
   and QoS Data (8).
3. **Track** per-link (src → dst) packet timestamps in a sliding window.
4. **Alert** when the rate inside any window exceeds the threshold.

These frame types are the hallmark of CSI-based sensing systems — they carry
no payload and are transmitted at extreme rates purely to generate CSI
measurements at the receiver.

---

## License

MIT
