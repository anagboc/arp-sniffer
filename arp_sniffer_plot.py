#!/usr/bin/env python3
"""
arp_tool.py - ARP sniffer + optional responder + colored output + JSON export

This script passively sniffs ARP traffic using Scapy and, optionally, replies to ARP
requests for a specific IP. It can also export JSON snapshots of the in-memory
ARP event history and print periodic summaries to the console.

Basic usage:
 sudo python3 arp_tool.py -i en0 --json out.json
 sudo python3 arp_tool.py -i en0 --respond --responder-ip 192.168.1.1 --mac AA:BB:...

Notes:
 - Laboratory/testing tool. Requires privileges for packet sniffing and should
   only be used on networks you control.
"""

import argparse
import json
import logging
import sys
import threading
import time
from collections import Counter, deque
from datetime import datetime

# colorama fallback
try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init()
except Exception:
    class _C:
        RESET = "\033[0m"
        RED = "\033[31m"
        GREEN = "\033[32m"
        YELLOW = "\033[33m"
        CYAN = "\033[36m"
        MAGENTA = "\033[35m"
    Fore = type("F", (), {"RED": _C.RED, "GREEN": _C.GREEN, "YELLOW": _C.YELLOW, "CYAN": _C.CYAN, "MAGENTA": _C.MAGENTA})
    Style = type("S", (), {"RESET_ALL": _C.RESET})

# scapy import
try:
    from scapy.all import sniff, sendp, Ether, ARP, get_if_hwaddr, srp, get_if_addr
except Exception as e:
    print("ERROR: scapy is not available. Use a venv or install scapy. Details:", e)
    sys.exit(1)

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

# global structures
lock = threading.Lock()
events = deque()  # (ts, op, hwsrc, psrc, pdst, iface)
HISTORY_SECONDS = 300


def format_time(ts=None):
    """Return a human-readable HH:MM:SS for a timestamp."""
    return time.strftime("%H:%M:%S", time.localtime(ts or time.time()))


def build_and_send_arp_reply(iface, our_mac, requester_mac, requester_ip, target_ip):
    """Build and send an ARP reply packet (ARP is-at) to a requester.

    Returns the Scapy packet that was sent.
    """
    arp_reply = Ether(dst=requester_mac, src=our_mac) / ARP(
        op=2,
        hwsrc=our_mac,
        psrc=target_ip,
        hwdst=requester_mac,
        pdst=requester_ip
    )
    sendp(arp_reply, iface=iface, verbose=False)
    return arp_reply


def create_packet_handler(iface, do_respond, responder_ip, our_mac, display_filter_ip):
    """Factory that returns a packet handler function for Scapy's sniff callback.

    The returned handler appends ARP events to the shared `events` deque and,
    if configured, replies to ARP requests for `responder_ip` using `our_mac`.
    """
    def handle_packet(pkt):
        if ARP not in pkt:
            return
        op = int(pkt[ARP].op)
        ts = time.time()
        hwsrc = pkt[ARP].hwsrc
        hwdst = pkt[ARP].hwdst if hasattr(pkt[ARP], "hwdst") else None
        psrc = pkt[ARP].psrc
        pdst = pkt[ARP].pdst

        # optional IP filter to display/store only events related to a single IP
        if display_filter_ip and not (psrc == display_filter_ip or pdst == display_filter_ip):
            return

        with lock:
            events.append((ts, op, hwsrc, psrc, pdst, iface))

        if op == 1:
            print(f"{Fore.CYAN}[{format_time(ts)}] ARP REQUEST{Style.RESET_ALL}: {Fore.YELLOW}{hwsrc}{Style.RESET_ALL} ({psrc}) -> Who has {Fore.MAGENTA}{pdst}{Style.RESET_ALL}?")
            if do_respond and responder_ip and pdst == responder_ip:
                try:
                    build_and_send_arp_reply(iface, our_mac, hwsrc, psrc, pdst)
                    print(f"    {Fore.GREEN}-> Sent ARP Reply{Style.RESET_ALL}: {pdst} is-at {our_mac} to {hwsrc}")
                except Exception as e:
                    print(f"{Fore.RED}    -> Error sending reply:{Style.RESET_ALL} {e}")
        elif op == 2:
            print(f"{Fore.GREEN}[{format_time(ts)}] ARP REPLY{Style.RESET_ALL}: {Fore.MAGENTA}{psrc}{Style.RESET_ALL} is-at {Fore.YELLOW}{hwsrc}{Style.RESET_ALL} (dest: {hwdst} / {pdst})")
        else:
            print(f"[{format_time(ts)}] ARP op={op} seen: {psrc} / {pdst} / {hwsrc}")

    return handle_packet


def start_sniff_thread(iface, handler):
    """Run Scapy's sniff on the given interface and forward packets to handler."""
    sniff(iface=iface, filter="arp", prn=handler, store=False)


def dump_snapshot(json_path):
    """Write a JSON snapshot of the current event history to `json_path`."""
    with lock:
        evento_list = []
        for ts, op, hwsrc, psrc, pdst, iface in list(events):
            evento_list.append({
                "ts": datetime.utcfromtimestamp(ts).isoformat() + "Z",
                "op": int(op),
                "hwsrc": hwsrc,
                "psrc": psrc,
                "pdst": pdst,
                "iface": iface
            })
    summary = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "history_seconds": HISTORY_SECONDS,
        "events_count": len(evento_list),
        "events": evento_list
    }
    try:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
        print(f"{Fore.CYAN}[i]{Style.RESET_ALL} Snapshot saved to {json_path} ({len(evento_list)} events).")
    except Exception as e:
        print(f"{Fore.RED}[!] Error saving JSON: {e}{Style.RESET_ALL}")


def start_summary_loop(json_path, summary_interval):
    """Periodically print a short summary of recent ARP activity and optionally dump JSON."""
    try:
        while True:
            time.sleep(summary_interval)
            cutoff = time.time() - HISTORY_SECONDS
            with lock:
                while events and events[0][0] < cutoff:
                    events.popleft()
                req_cnt = Counter(evt[4] for evt in events if evt[1] == 1)
                rep_cnt = Counter(evt[3] for evt in events if evt[1] == 2)

            print("\n" + "=" * 40)
            print(f"{Fore.CYAN}=== Summary (last {HISTORY_SECONDS} s) ==={Style.RESET_ALL}")
            print(f"{Fore.YELLOW}Top targets (REQUESTs):{Style.RESET_ALL}")
            if req_cnt:
                for ip, c in req_cnt.most_common(10):
                    print(f"  {ip}: {c}")
            else:
                print("  (no recent requests)")

            print(f"{Fore.GREEN}Top announcers (REPLYs):{Style.RESET_ALL}")
            if rep_cnt:
                for ip, c in rep_cnt.most_common(10):
                    print(f"  {ip}: {c}")
            else:
                print("  (no recent replies)")
            print("=" * 40 + "\n")

            if json_path:
                dump_snapshot(json_path)
    except KeyboardInterrupt:
        pass


def parse_args():
    p = argparse.ArgumentParser(description="arp_tool.py - sniffer + optional responder (laboratory use)")
    p.add_argument("-i", "--iface", required=True, help="Interface to listen on (eg: en0, eth0)")
    p.add_argument("--filter-ip", help="(optional) only show events related to this IP (psrc or pdst)")
    p.add_argument("--respond", action="store_true", help="Enable responder mode (send ARP Reply when asked for --responder-ip)")
    p.add_argument("--responder-ip", help="IP that the script will reply for (eg: 192.168.1.1). Required if --respond.")
    p.add_argument("--mac", help="MAC to announce if responding (default: interface MAC)")
    p.add_argument("--json", help="JSON file to export snapshot on exit / periodic snapshots")
    p.add_argument("--summary-interval", type=int, default=30, help="Seconds between printed summaries (default: 5)")
    p.add_argument("--history-seconds", type=int, default=300, help="How many seconds to keep in history (default: 300)")
    return p.parse_args()


def main():
    global HISTORY_SECONDS
    args = parse_args()

    if args.respond and not args.responder_ip:
        print("ERROR: --respond requires --responder-ip.")
        sys.exit(1)

    iface = args.iface
    display_filter_ip = args.filter_ip
    do_respond = args.respond
    responder_ip = args.responder_ip
    json_path = args.json
    HISTORY_SECONDS = args.history_seconds
    summary_interval = args.summary_interval

    try:
        our_mac = args.mac or get_if_hwaddr(iface)
    except Exception as e:
        print(f"{Fore.RED}ERROR: could not obtain interface MAC for {iface}: {e}{Style.RESET_ALL}")
        sys.exit(1)

    print(f"{Fore.CYAN}[i]{Style.RESET_ALL} Listening on {iface}. filter-ip={display_filter_ip}. Responder? {do_respond} (responder-ip={responder_ip})")
    print(f"{Fore.CYAN}[i]{Style.RESET_ALL} Will announce MAC {our_mac} if responding.")
    if json_path:
        print(f"{Fore.CYAN}[i]{Style.RESET_ALL} Export JSON -> {json_path}")

    handler = create_packet_handler(iface, do_respond, responder_ip, our_mac, display_filter_ip)

    t_sniff = threading.Thread(target=start_sniff_thread, args=(iface, handler), daemon=True)
    t_sniff.start()

    # main summary loop
    try:
        start_summary_loop(json_path, summary_interval)
    except KeyboardInterrupt:
        print("\n" + Fore.YELLOW + "[*] Interrupted by user. Saving snapshot..." + Style.RESET_ALL)
        if json_path:
            dump_snapshot(json_path)
        print(Fore.CYAN + "[*] Exiting." + Style.RESET_ALL)
        sys.exit(0)


if __name__ == "__main__":
    main()
