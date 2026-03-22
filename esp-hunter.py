#!/usr/bin/env python3
"""
ESP32 Hunter & Proximity Tracker (Dashboard Edition)
===================================================
A live, flicker-free terminal dashboard to hunt down rogue IoT devices,
track MAC spoofing, and measure physical proximity via RF signal strength.
"""

import argparse
import subprocess
import threading
import time
from collections import deque
from scapy.all import sniff, Dot11, Dot11Elt, RadioTap

CHANNELS_24GHZ = list(range(1, 14))

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"

class ChannelHopper(threading.Thread):
    """Background thread that hops Wi-Fi channels."""
    def __init__(self, interface: str, channels: list, interval: float):
        super().__init__(daemon=True)
        self.interface = interface
        self.channels = channels
        self.interval = interval
        self.current_channel = channels[0]
        self._stop_event = threading.Event()

    def run(self):
        idx = 0
        while not self._stop_event.is_set():
            ch = self.channels[idx % len(self.channels)]
            try:
                subprocess.run(
                    ["iw", "dev", self.interface, "set", "channel", str(ch)],
                    capture_output=True, timeout=2
                )
                self.current_channel = ch
            except Exception:
                pass
            idx += 1
            self._stop_event.wait(self.interval)

    def stop(self):
        self._stop_event.set()


class ESPHunter:
    def __init__(self, interface: str, target_mac: str, rssi_trap: int, min_rssi: int, timeout: int, exclude_macs: list, hopper: ChannelHopper = None):
        self.interface = interface
        self.target_mac = target_mac.lower()
        self.rssi_trap = rssi_trap
        self.min_rssi = min_rssi
        self.timeout = timeout
        self.excluded_macs = {m.lower() for m in exclude_macs} if exclude_macs else set()
        
        self.known_networks = {}   
        
        # Dashboard tracking
        self.devices = {} 
        self.recent_alerts = deque(maxlen=5) 
        self.alert_history = {} 
        
        # --- UPDATED: Target Activity Tracking ---
        self.target_destinations = {} 
        
        self.hopper = hopper
        self.last_draw = 0.0
        self.recently_alerted_prox = {}

        print(f"\n{BOLD}{CYAN}📡 ESP32 Fox Hunt Initialized 📡{RESET}")
        print("Listening for transmissions... Dashboard will appear in a moment.\n")

    def is_randomized_mac(self, mac: str) -> bool:
        try:
            first_octet = int(mac.split(':')[0], 16)
            return bool(first_octet & 0x02)
        except:
            return False

    def extract_ssid(self, pkt, dot11):
        if dot11.type == 0 and dot11.subtype in (8, 5): 
            bssid = (dot11.addr3 or dot11.addr2 or "").lower()
            if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
                return None
            ssid = ""
            elt = pkt.getlayer(Dot11Elt)
            while elt:
                if elt.ID == 0:  
                    try:
                        ssid = elt.info.decode("utf-8", errors="ignore")
                    except:
                        pass
                    break
                elt = elt.payload.getlayer(Dot11Elt)
            if ssid:
                self.known_networks[bssid] = ssid
                return ssid
        return None

    def draw_dashboard(self):
        now = time.time()
        output = []
        
        output.append("\033[H") 
        
        ch_text = f"Ch: {self.hopper.current_channel}" if self.hopper else "Ch: fixed"
        filter_text = f" | Filter: > {self.min_rssi} dBm | Timeout: {self.timeout}s" 
        output.append(f"{BOLD}{CYAN}📡 ESP-HUNTER DASHBOARD 📡{RESET} | {self.interface} | {ch_text} | Target: {self.target_mac}{filter_text}\033[K")
        output.append(f"Exclusions: {', '.join(self.excluded_macs) if self.excluded_macs else 'None'}\033[K")
        output.append("-" * 85 + "\033[K")
        output.append(f"{'BSSID':<18} {'STATION':<18} {'PWR':<5} {'FRAMES':<8} {'PROBES/NOTES'}\033[K")
        output.append("-" * 85 + "\033[K")

        sorted_devices = sorted(self.devices.items(), key=lambda x: x[1]['pwr'], reverse=True)

        for mac, data in sorted_devices:
            if mac in self.excluded_macs:
                continue

            target_bssid = None
            if self.target_mac in self.devices:
                target_bssid = self.devices[self.target_mac]['bssid']

            is_target_group = (mac == self.target_mac) or (target_bssid and mac == target_bssid)
            is_stale = (now - data['last_seen']) > self.timeout

            if is_stale and not is_target_group:
                continue

            if self.min_rssi > -100 and data['pwr'] < self.min_rssi and not is_target_group:
                continue

            bssid_str = data['bssid'] if data['bssid'] else "(not associated)"
            
            if is_stale and is_target_group:
                pwr_str = "LOST"
            else:
                pwr_str = str(data['pwr']) if data['pwr'] != -100 else "-1"
            
            station_str = f"{YELLOW}{mac}{RESET}" if mac == self.target_mac else mac
            
            probes = ", ".join(list(data['probes'])[:2]) 
            if data['is_spoof']:
                probes += f" {MAGENTA}[SPOOFED]{RESET}"

            output.append(f"{bssid_str:<18} {station_str:<18} {pwr_str:<5} {data['frames']:<8} {probes}\033[K")

        # --- UPDATED: Live Target Events Dock ---
        if self.target_destinations:
            output.append("\n" + "=" * 85 + "\033[K")
            output.append(f"{YELLOW}{BOLD}🎯 RECENT TARGET ACTIVITY 🎯{RESET}\033[K")
            
            # Sort target destinations by how recently they were attacked, grab the top 4
            active_targets = sorted(self.target_destinations.items(), key=lambda x: x[1]['last_seen'], reverse=True)[:4]
            
            for dst_mac, t_data in active_targets:
                last_sec_ago = int(now - t_data['last_seen'])
                history = t_data['history']
                
                # Calculate Live Stats
                avg_str = "N/A"
                if len(history) > 1:
                    intervals = [history[i] - history[i-1] for i in range(1, len(history))]
                    avg_interval = int(sum(intervals) / len(intervals))
                    avg_str = f"{avg_interval}s"

                output.append(f"{YELLOW}[TARGET UPDATE]{RESET} ESP32 targeting {BOLD}{dst_mac}{RESET} ('{t_data['ssid']}') | {CYAN}Last: {last_sec_ago}s ago | Avg Int: {avg_str}{RESET}\033[K")

        # Live Alarm Dock
        if self.recent_alerts:
            output.append("\n" + "=" * 85 + "\033[K")
            output.append(f"{RED}{BOLD}🚨 RECENT PROXIMITY ALARMS (Stronger than {self.rssi_trap} dBm) 🚨{RESET}\033[K")
            for alert in self.recent_alerts:
                mac = alert['mac']
                history = self.alert_history[mac]
                
                last_sec_ago = int(now - alert['time'])
                
                avg_str = "N/A"
                if len(history) > 1:
                    intervals = [history[i] - history[i-1] for i in range(1, len(history))]
                    avg_interval = int(sum(intervals) / len(intervals))
                    avg_str = f"{avg_interval}s"

                output.append(f"🔥 {alert['time_str']} | {BOLD}{alert['pwr']} dBm{RESET} | MAC: {mac} {alert['spoof_tag']} | Net: {alert['ssid_tag']} | {CYAN}Last: {last_sec_ago}s ago | Avg Int: {avg_str}{RESET}\033[K")

        output.append("\033[J")
        print("\n".join(output), end="", flush=True)

    def process_packet(self, pkt):
        if not pkt.haslayer(Dot11):
            return

        dot11 = pkt.getlayer(Dot11)
        found_ssid = self.extract_ssid(pkt, dot11)

        src = (dot11.addr2 or "").lower()
        dst = (dot11.addr1 or "").lower()
        bssid = (dot11.addr3 or "").lower()
        now = time.time()

        if not src or src == "ff:ff:ff:ff:ff:ff":
            return

        pkt_rssi = -100
        if pkt.haslayer(RadioTap):
            rt = pkt.getlayer(RadioTap)
            sig = getattr(rt, "dBm_AntSignal", None)
            if sig is not None:
                pkt_rssi = int(sig)

        if src not in self.devices:
            self.devices[src] = {
                "bssid": None, 
                "pwr": -100, 
                "frames": 0, 
                "probes": set(),
                "is_spoof": self.is_randomized_mac(src),
                "last_seen": now
            }
        else:
            self.devices[src]["last_seen"] = now 
        
        self.devices[src]["frames"] += 1
        if pkt_rssi != -100:
            self.devices[src]["pwr"] = pkt_rssi
        
        if bssid in self.known_networks:
            self.devices[src]["bssid"] = bssid
        
        if found_ssid:
            self.devices[src]["probes"].add(found_ssid)
        elif dst in self.known_networks:
             self.devices[src]["probes"].add(self.known_networks[dst])

        # --- UPDATED: Target Destination Tracking Logic ---
        if src == self.target_mac and dst and dst != "ff:ff:ff:ff:ff:ff":
            ssid = self.known_networks.get(dst, "Waiting...")
            
            if dst not in self.target_destinations:
                # Initialize a new destination with a maxlen of 50 to prevent memory bloat
                self.target_destinations[dst] = {
                    'ssid': ssid,
                    'last_seen': now,
                    'history': deque([now], maxlen=50) 
                }
            else:
                self.target_destinations[dst]['last_seen'] = now
                
                # Update SSID dynamically if we find it
                if self.target_destinations[dst]['ssid'] == "Waiting...":
                    self.target_destinations[dst]['ssid'] = ssid
                
                # Throttle history appends to 2 seconds to calculate meaningful burst intervals
                if now - self.target_destinations[dst]['history'][-1] > 2.0:
                    self.target_destinations[dst]['history'].append(now)

        # Alarm Logic
        if pkt_rssi >= self.rssi_trap and src not in self.excluded_macs:
            last_alert = self.recently_alerted_prox.get(src, 0)
            if now - last_alert > 60.0:  
                ssid_tag = list(self.devices[src]["probes"])[0] if self.devices[src]["probes"] else "Unknown"
                spoof_tag = f"{MAGENTA}[SPOOFED]{RESET}" if self.devices[src]["is_spoof"] else "[HARDWARE]"
                
                if src not in self.alert_history:
                    self.alert_history[src] = []
                self.alert_history[src].append(now)

                alert_data = {
                    'mac': src,
                    'pwr': pkt_rssi,
                    'spoof_tag': spoof_tag,
                    'ssid_tag': ssid_tag,
                    'time_str': time.strftime('%H:%M:%S'),
                    'time': now
                }
                
                self.recent_alerts.appendleft(alert_data)
                self.recently_alerted_prox[src] = now

        if now - self.last_draw > 0.5:
            self.draw_dashboard()
            self.last_draw = now

def main():
    parser = argparse.ArgumentParser(description="ESP32 Fox Hunter Dashboard")
    parser.add_argument("-i", "--iface", required=True, help="Monitor mode interface (e.g., wlan0mon)")
    parser.add_argument("-t", "--target", default="00:00:00:00:00:00", help="Target MAC address to highlight")
    parser.add_argument("--rssi", type=int, default=-40, help="Proximity Alarm threshold (default: -40)")
    parser.add_argument("--min-rssi", type=int, default=-100, help="Hide devices weaker than this (e.g., -50)")
    parser.add_argument("--timeout", type=int, default=15, help="Seconds before a silent device is hidden (default: 15)")
    parser.add_argument("-e", "--exclude", action="append", default=[], help="MAC address to ignore completely")
    parser.add_argument("-c", "--channel", type=int, default=0, help="Lock to a single channel (0 = hop all, default: 0)")
    parser.add_argument("--hop-interval", type=float, default=0.5, help="Seconds between channel hops (default: 0.5)")
    args = parser.parse_args()

    hopper = None
    if args.channel == 0:
        hopper = ChannelHopper(args.iface, CHANNELS_24GHZ, args.hop_interval)
        hopper.start()
        print(f"{CYAN}Channel hopping enabled (interval: {args.hop_interval}s){RESET}")
    else:
        # Lock to a single channel
        subprocess.run(["iw", "dev", args.iface, "set", "channel", str(args.channel)], capture_output=True)
        print(f"{CYAN}Locked to channel {args.channel}{RESET}")

    hunter = ESPHunter(args.iface, args.target, args.rssi, args.min_rssi, args.timeout, args.exclude, hopper)

    try:
        sniff(iface=args.iface, prn=hunter.process_packet, store=False, monitor=True)
    except KeyboardInterrupt:
        if hopper:
            hopper.stop()
        print(f"\n\n{GREEN}Hunt terminated.{RESET}")

if __name__ == "__main__":
    main()