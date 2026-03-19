#!/usr/bin/env python3
"""
ESP32 Hunter & Proximity Tracker (Dashboard Edition)
"""

import argparse
import time
import csv
from datetime import datetime
from collections import deque
from scapy.all import sniff, Dot11, Dot11Elt, RadioTap

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"

class ESPHunter:
    def __init__(self, interface: str, target_mac: str, rssi_trap: int, min_rssi: int, exclude_macs: list):
        self.interface = interface
        self.target_mac = target_mac.lower()
        self.rssi_trap = rssi_trap
        self.min_rssi = min_rssi
        self.excluded_macs = {m.lower() for m in exclude_macs} if exclude_macs else set()
        
        self.known_networks = {}   
        
        # Dashboard tracking
        self.devices = {} 
        self.recent_alerts = deque(maxlen=5) 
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
                return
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
        print("\033[2J\033[H", end="")
        
        # Updated header to show the active display filter
        filter_text = f" | Display Filter: > {self.min_rssi} dBm" if self.min_rssi > -100 else ""
        print(f"{BOLD}{CYAN}📡 ESP-HUNTER DASHBOARD 📡{RESET} | Interface: {self.interface} | Target: {self.target_mac}{filter_text}")
        print(f"Exclusions: {', '.join(self.excluded_macs) if self.excluded_macs else 'None'}")
        print("-" * 85)
        print(f"{'BSSID':<18} {'STATION':<18} {'PWR':<5} {'FRAMES':<8} {'PROBES/NOTES'}")
        print("-" * 85)

        sorted_devices = sorted(self.devices.items(), key=lambda x: x[1]['pwr'], reverse=True)

        for mac, data in sorted_devices:
            # --- NEW FILTER LOGIC ---
            # Skip drawing this row if the signal is weaker than the minimum threshold
            if self.min_rssi > -100 and data['pwr'] < self.min_rssi:
                continue

            bssid_str = data['bssid'] if data['bssid'] else "(not associated)"
            pwr_str = str(data['pwr']) if data['pwr'] != -100 else "-1"
            
            station_str = f"{YELLOW}{mac}{RESET}" if mac == self.target_mac else mac
            
            probes = ", ".join(list(data['probes'])[:2]) 
            if data['is_spoof']:
                probes += f" {MAGENTA}[SPOOFED]{RESET}"

            print(f"{bssid_str:<18} {station_str:<18} {pwr_str:<5} {data['frames']:<8} {probes}")

        if self.recent_alerts:
            print("\n" + "=" * 85)
            print(f"{RED}{BOLD}🚨 RECENT PROXIMITY ALARMS (Stronger than {self.rssi_trap} dBm) 🚨{RESET}")
            for alert in self.recent_alerts:
                print(alert)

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
                "is_spoof": self.is_randomized_mac(src)
            }
        
        self.devices[src]["frames"] += 1
        if pkt_rssi != -100:
            self.devices[src]["pwr"] = pkt_rssi
        
        if bssid in self.known_networks:
            self.devices[src]["bssid"] = bssid
        
        if found_ssid:
            self.devices[src]["probes"].add(found_ssid)
        elif dst in self.known_networks:
             self.devices[src]["probes"].add(self.known_networks[dst])

        if pkt_rssi >= self.rssi_trap and src not in self.excluded_macs:
            last_alert = self.recently_alerted_prox.get(src, 0)
            if now - last_alert > 60.0:  
                ssid_tag = list(self.devices[src]["probes"])[0] if self.devices[src]["probes"] else "Unknown"
                spoof_tag = f"{MAGENTA}[SPOOFED]{RESET}" if self.devices[src]["is_spoof"] else "[HARDWARE]"
                
                alert_msg = f"🔥 {time.strftime('%H:%M:%S')} | {BOLD}{pkt_rssi} dBm{RESET} | MAC: {src} {spoof_tag} | Net: {ssid_tag}"
                self.recent_alerts.appendleft(alert_msg)
                self.recently_alerted_prox[src] = now

        if now - self.last_draw > 0.5:
            self.draw_dashboard()
            self.last_draw = now

def main():
    parser = argparse.ArgumentParser(description="ESP32 Fox Hunter Dashboard")
    parser.add_argument("-i", "--iface", required=True, help="Monitor mode interface")
    parser.add_argument("-t", "--target", default="00:00:00:00:00:00", help="MAC address to highlight")
    parser.add_argument("--rssi", type=int, default=-40, help="Proximity Alarm threshold (default: -40)")
    
    # --- NEW ARGUMENT ---
    parser.add_argument("--min-rssi", type=int, default=-100, help="Hide devices from the dashboard weaker than this (e.g., -50)")
    
    parser.add_argument("-e", "--exclude", action="append", default=[], help="MAC address to ignore for alarms")
    args = parser.parse_args()

    # Pass the new argument into the class
    hunter = ESPHunter(args.iface, args.target, args.rssi, args.min_rssi, args.exclude)

    try:
        sniff(iface=args.iface, prn=hunter.process_packet, store=False, monitor=True)
    except KeyboardInterrupt:
        print(f"\n{GREEN}Hunt terminated.{RESET}")

if __name__ == "__main__":
    main()