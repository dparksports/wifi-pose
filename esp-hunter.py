#!/usr/bin/env python3
"""
ESP32 Hunter & Proximity Tracker
================================
Tracks specific MAC behaviors AND acts as an RF Geiger Counter to 
hunt down devices based on sheer physical signal strength.
Includes exclusions/whitelisting for your own home equipment.

Usage:
    sudo python3 esp_hunter.py -i wlan0mon -t 26:4c:ab:4e:fb:25 --rssi -40 -e e4:38:83:53:57:82
"""

import argparse
import time
import statistics
import csv
from datetime import datetime
from collections import deque
from scapy.all import sniff, Dot11, Dot11Elt, RadioTap, Dot11Deauth, sendp

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"

class ESPHunter:
    def __init__(self, interface: str, target_mac: str, enable_jamming: bool, rssi_trap: int, exclude_macs: list):
        self.interface = interface
        self.target_mac = target_mac.lower()
        self.enable_jamming = enable_jamming
        self.rssi_trap = rssi_trap
        self.excluded_macs = {m.lower() for m in exclude_macs} if exclude_macs else set()
        
        self.last_seen = 0.0
        self.current_rssi = None
        self.known_networks = {}   
        self.destinations = {}     
        
        self.timestamps = deque(maxlen=50)       
        self.rate_window = deque(maxlen=100)     
        self.baseline_rate = 0.0

        # Prevent spamming proximity alerts for the same MAC
        self.recently_alerted_prox = {}
        
        print(f"\n{BOLD}{CYAN}📡 ESP32 Fox Hunt Initialized 📡{RESET}")
        print(f"Behavior Target : {self.target_mac}")
        print(f"Proximity Trap  : Alerting on ANY device stronger than {self.rssi_trap} dBm")
        if self.excluded_macs:
            print(f"Whitelisted     : {', '.join(self.excluded_macs)} (Ignored by Proximity Trap)")
        print(f"Interface       : {self.interface}")
        print("Listening for rogue transmissions...\n")

    def is_randomized_mac(self, mac: str) -> bool:
        """Check the Locally Administered bit to see if the MAC is spoofed software."""
        try:
            first_octet = int(mac.split(':')[0], 16)
            return bool(first_octet & 0x02)
        except:
            return False

    def check_trigger_behavior(self, now):
        while self.rate_window and self.rate_window[0] < now - 60:
            self.rate_window.popleft()
            
        total_last_60s = len(self.rate_window)
        recent_burst = sum(1 for t in self.rate_window if t > now - 2)
        
        slow_packets = total_last_60s - recent_burst
        self.baseline_rate = slow_packets / 58.0 if slow_packets > 0 else 0.1
        current_rate = recent_burst / 2.0
        
        if current_rate > (self.baseline_rate * 5) and current_rate > 5:
            return True, current_rate
        return False, current_rate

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
                    except Exception:
                        pass
                    break
                elt = elt.payload.getlayer(Dot11Elt)
            if ssid:
                self.known_networks[bssid] = ssid

    def process_packet(self, pkt):
        if not pkt.haslayer(Dot11):
            return

        dot11 = pkt.getlayer(Dot11)
        
        # Always extract SSIDs first so we learn the name of whitelisted routers
        self.extract_ssid(pkt, dot11)

        src = (dot11.addr2 or "").lower()
        dst = (dot11.addr1 or "").lower()
        now = time.time()

        # --- WHITELIST CHECK ---
        # If the packet was SENT by your router, ignore it completely so it doesn't trigger the proximity alarm.
        if src in self.excluded_macs:
            return

        # Extract Signal Strength (RSSI)
        pkt_rssi = None
        if pkt.haslayer(RadioTap):
            rt = pkt.getlayer(RadioTap)
            sig = getattr(rt, "dBm_AntSignal", None)
            if sig is not None:
                pkt_rssi = int(sig)

        # --- UNIVERSAL PROXIMITY TRAP (Catches MAC Spoofing) ---
        if pkt_rssi is not None and pkt_rssi >= self.rssi_trap and src != "ff:ff:ff:ff:ff:ff":
            last_alert = self.recently_alerted_prox.get(src, 0)
            if now - last_alert > 5.0:  # Only alert once every 5 seconds per MAC
                is_spoof = self.is_randomized_mac(src)
                spoof_tag = f"{MAGENTA}[SPOOFED MAC]{RESET}" if is_spoof else "[HARDWARE MAC]"
                ssid_tag = self.known_networks.get(src, "Unknown/Hidden")
                
                print(f"\n{RED}{BOLD}🔥 PROXIMITY ALARM 🔥{RESET}")
                print(f"   Device is extremely close: {BOLD}{pkt_rssi} dBm{RESET}")
                print(f"   MAC Address : {src} {spoof_tag}")
                print(f"   Network Name: {ssid_tag}")
                self.recently_alerted_prox[src] = now

        # --- SPECIFIC TARGET BEHAVIOR TRACKING ---
        if src != self.target_mac:
            return

        self.last_seen = now
        self.timestamps.append(now)
        self.rate_window.append(now)
        self.current_rssi = pkt_rssi

        if dst and dst != "ff:ff:ff:ff:ff:ff" and dst not in self.destinations:
            ssid = self.known_networks.get(dst)
            self.destinations[dst] = ssid
            print(f"\n{YELLOW}[TARGET UPDATE]{RESET} ESP32 targeting {BOLD}{dst}{RESET} ('{ssid or 'Waiting...'}')")

        is_trigger, current_rate = self.check_trigger_behavior(now)
        if is_trigger:
            print(f"\n{RED}{BOLD}🚨 BEHAVIOR TRIGGER DETECTED! 🚨{RESET} (Rate: {current_rate:.1f} pkt/s | {self.current_rssi} dBm)")

        if len(self.rate_window) % 15 == 0:
            print(f"  Target Status: {current_rate:.1f} pkts/sec | Signal: {self.current_rssi} dBm", end="\r")

def main():
    parser = argparse.ArgumentParser(description="ESP32 Fox Hunter")
    parser.add_argument("-i", "--iface", required=True, help="Monitor mode interface")
    parser.add_argument("-t", "--target", required=True, help="MAC address of the rogue ESP32")
    parser.add_argument("--jam", action="store_true", help="Enable active Deauth countermeasures")
    parser.add_argument("--rssi", type=int, default=-40, help="Alert if ANY device is stronger than this (default: -40)")
    parser.add_argument("-e", "--exclude", action="append", default=[], help="MAC address to ignore for proximity alarms (can be used multiple times)")
    args = parser.parse_args()

    hunter = ESPHunter(args.iface, args.target, args.jam, args.rssi, args.exclude)

    try:
        sniff(iface=args.iface, prn=hunter.process_packet, store=False, monitor=True)
    except KeyboardInterrupt:
        print(f"\n\n{GREEN}Hunt terminated.{RESET}")

if __name__ == "__main__":
    main()