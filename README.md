

> ⚠️ **Warning: Legal and Ethical Notice**
>
> Using this tool in **responder mode** (`--respond`) can actively send ARP replies on the network and may be considered intrusive or illegal in environments you do not own or control.  
> It should **only be used for testing or educational purposes** in **controlled laboratory networks** where you have explicit authorization.
>
> The author assumes **no responsibility** for any misuse or damage caused by improper or unauthorized use.

# ARP Sniffer Tool

A lightweight Python tool that **monitors ARP traffic** on a given network interface using [Scapy](https://scapy.net/).  
It can passively **sniff ARP requests and replies**, optionally **respond** to ARP requests for a specific IP, and **export event history to JSON** with periodic summaries in the console.

---

## 📦 Features

- 🕵️ Passive ARP sniffing (requests and replies)
- 💬 Optional responder mode for a specific IP
- 🧾 JSON export of ARP activity snapshots
- 🕑 Periodic console summaries with colorized output
- 🧠 Thread-safe event collection
- 🧰 Simple, self-contained Python script — no dependencies beyond `scapy` and `colorama`

---

## ⚙️ Requirements

- Python **3.8+**
- Packages:
  ```bash
  pip install scapy colorama
  ```
- Administrator/root privileges for sniffing network traffic.

---

## 🚀 Usage

### Basic sniffing (passive mode)
Listen on a specific interface:
```bash
sudo python3 arp_sniffer_plot.py -i en0
```

### Sniffing and exporting to JSON
```bash
sudo python3 arp_sniffer_plot.py -i en0 --json arp_log.json
```

### Responding to ARP requests
Simulate a device at a given IP (for controlled tests only):
```bash
sudo python3 arp_sniffer_plot.py -i en0 --respond --responder-ip 192.168.1.1
```

### Filtering for a specific IP
Only display ARP traffic involving that IP:
```bash
sudo python3 arp_sniffer_plot.py -i en0 --filter-ip 192.168.1.42
```

---

## ⏱ Parameters

| Argument | Default | Description |
|-----------|----------|-------------|
| `-i, --iface` | *(required)* | Interface to listen on (e.g., `en0`, `eth0`). |
| `--filter-ip` | — | Show only events involving a given IP. |
| `--respond` | — | Enable responder mode (sends ARP replies). |
| `--responder-ip` | — | IP for which to respond (required with `--respond`). |
| `--mac` | Interface MAC | Custom MAC to announce when responding. |
| `--json` | — | Path to JSON file for snapshots (optional). |
| `--summary-interval` | 30 s | Time between printed summaries. |
| `--history-seconds` | 300 s | How long to keep ARP events in memory. |

---

## 📊 Output Example

```
[i] Listening on en0. filter-ip=None. Responder? False (responder-ip=None)
[15:42:11] ARP REQUEST: 00:11:22:33:44:55 (192.168.1.10) -> Who has 192.168.1.1?
[15:42:11] ARP REPLY: 192.168.1.1 is-at aa:bb:cc:dd:ee:ff
========================================
=== Summary (last 300 s) ===
Top targets (REQUESTs):
  192.168.1.1: 23
Top announcers (REPLYs):
  192.168.1.1: 23
========================================
```

---

## 🧰 JSON Snapshot Example

```json
{
  "generated_at": "2025-11-11T14:00:00Z",
  "history_seconds": 300,
  "events_count": 12,
  "events": [
    {
      "ts": "2025-11-11T13:59:55Z",
      "op": 1,
      "hwsrc": "00:11:22:33:44:55",
      "psrc": "192.168.1.10",
      "pdst": "192.168.1.1",
      "iface": "en0"
    }
  ]
}
```

---

## 🧠 Notes

- The tool is **passive by default** — it does **not send any packets** unless `--respond` is enabled.
- Use responder mode only in **controlled lab environments**.
- Requires elevated privileges (`sudo`) for raw packet capture.
- Tested on macOS, Linux, and WSL2 (Windows Subsystem for Linux).

---

## 🧑‍💻 Author

Developed by **Andreu Aguilar** as part of a cybersecurity and network analysis toolkit.

---

## ⚠️ Disclaimer

This software is for **educational and testing purposes only**.  
Use it **only** on networks you own or have explicit permission to analyze.

---

## 🧩 Quick Start (for GitHub)

### Installation
```bash
git clone https://github.com/<your-username>/arp-sniffer.git
cd arp-sniffer
python3 -m venv .venv
source .venv/bin/activate
pip install scapy colorama
```

### Run
```bash
sudo python3 arp_sniffer_plot.py -i en0
```

### Optional JSON Export
```bash
sudo python3 arp_sniffer_plot.py -i en0 --json arp_log.json
```

### Example Output
```
[i] Listening on en0
[15:42:11] ARP REQUEST: 00:11:22:33:44:55 (192.168.1.10) -> Who has 192.168.1.1?
[15:42:11] ARP REPLY: 192.168.1.1 is-at aa:bb:cc:dd:ee:ff
```

---