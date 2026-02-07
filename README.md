# pyPathfinder 🎯

**Modern Python MITM Attack Tool with beautiful TUI**

A powerful Man-in-the-Middle attack tool built in Python, featuring a sleek terminal user interface inspired by modern CLI tools. Designed for security engineers to learn about network vulnerabilities and test network security.

![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)
![License MIT](https://img.shields.io/badge/license-MIT-green.svg)
![Platform Linux/macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)

---

## ⚠️ Legal Disclaimer

> **This tool is for EDUCATIONAL and AUTHORIZED SECURITY TESTING only.**
> 
> By using this tool, you agree that:
> - You have explicit authorization to test the target network
> - You understand the legal implications of unauthorized network attacks
> - You accept full responsibility for your actions
> 
> **Unauthorized access to computer networks is a CRIMINAL OFFENSE.**
> The authors are not responsible for any misuse of this tool.

---

## ✨ Features

### Attack Types
- **🎯 ARP Spoofing** - Intercept traffic via ARP cache poisoning
- **🌐 DNS Spoofing** - Redirect DNS queries to attacker-controlled IPs
- **📡 DHCP Spoofing** - Rogue DHCP server or pool exhaustion attacks

### Interface
- **Beautiful TUI** - Modern terminal interface with mouse support
- **CLI Commands** - Full CLI support for scripting and automation
- **Real-time Monitoring** - Live packet statistics and activity logs

---

## 🚀 Installation

### Prerequisites
- Python 3.10 or higher
- Root/sudo privileges (required for raw socket access)
- Linux or macOS (Windows has limited support)

### Install from source

```bash
# Clone the repository
git clone https://github.com/yourusername/pypathfinder.git
cd pypathfinder

# Install in development mode
pip install -e .

# Or install with development dependencies
pip install -e ".[dev]"

# Linux only: Install NetfilterQueue for DNS spoofing
pip install -e ".[linux]"
```

### Dependencies
- `scapy` - Packet manipulation
- `textual` - TUI framework
- `rich` - Terminal formatting
- `click` - CLI framework
- `netifaces` - Network interface detection

---

## 📖 Usage

### Launch TUI (Interactive Mode)

```bash
# Launch the beautiful terminal interface
sudo pypathfinder

# Or using Python module
sudo python -m pypathfinder
```

**TUI Keyboard Shortcuts:**
| Key | Action |
|-----|--------|
| `↑/↓` | Navigate |
| `Enter` | Select |
| `Esc` | Back |
| `q` | Quit |
| `?` | Help |

### CLI Commands (Headless Mode)

#### ARP Spoofing
```bash
# Basic ARP spoof between target and gateway
sudo pypathfinder arp-spoof -t 192.168.1.100 -g 192.168.1.1

# Specify interface and interval
sudo pypathfinder arp-spoof -t 192.168.1.100 -g 192.168.1.1 -i en0 --interval 0.5

# Disable IP forwarding (will cause DoS)
sudo pypathfinder arp-spoof -t 192.168.1.100 -g 192.168.1.1 --no-forward
```

#### DNS Spoofing
```bash
# Spoof a single domain
sudo pypathfinder dns-spoof -d example.com -r 192.168.1.50

# Spoof multiple domains
sudo pypathfinder dns-spoof -d example.com -d google.com -r 192.168.1.50

# Use regex patterns
sudo pypathfinder dns-spoof -d ".*\.google\.com" -r 192.168.1.50 --regex
```

#### DHCP Spoofing
```bash
# Rogue DHCP server
sudo pypathfinder dhcp-spoof -i en0 -s 192.168.1.50 -g 192.168.1.50

# DHCP starvation attack
sudo pypathfinder dhcp-spoof -i en0 -s 192.168.1.50 -g 192.168.1.50 -m starvation
```

#### Network Scanning
```bash
# List network interfaces
pypathfinder scan --list-interfaces

# Scan a network for hosts
sudo pypathfinder scan -n 192.168.1.0/24
```

---

## 🔧 Attack Details

### ARP Spoofing

ARP (Address Resolution Protocol) spoofing positions the attacker between the victim and gateway by sending forged ARP responses.

**How it works:**
1. Attacker sends ARP reply to victim: "I am the gateway" (with attacker's MAC)
2. Attacker sends ARP reply to gateway: "I am the victim" (with attacker's MAC)
3. Traffic flows: Victim → Attacker → Gateway → Attacker → Victim
4. Attacker can inspect, modify, or drop traffic

**Mitigations:**
- Static ARP entries
- Dynamic ARP Inspection (DAI)
- ARP spoofing detection tools

### DNS Spoofing

DNS spoofing intercepts DNS queries and returns forged responses, redirecting victims to malicious servers.

**How it works:**
1. Victim sends DNS query for `example.com`
2. Attacker intercepts and responds with malicious IP
3. Victim connects to attacker's server instead

**Mitigations:**
- DNSSEC
- DNS over HTTPS (DoH) / DNS over TLS (DoT)
- Monitoring for suspicious DNS responses

### DHCP Spoofing

**Rogue DHCP Server:**
- Responds to DHCP requests with attacker-controlled settings
- Can set attacker as gateway/DNS → MITM position

**DHCP Starvation:**
- Sends many DHCP requests with random MACs
- Exhausts DHCP pool → DoS for new clients

**Mitigations:**
- DHCP Snooping
- Port security
- 802.1X authentication

---

## 🏗️ Project Structure

```
pypathfinder/
├── pyproject.toml              # Project configuration
├── README.md                   # This file
└── src/pypathfinder/
    ├── __init__.py             # Package init with disclaimer
    ├── __main__.py             # Entry point
    ├── app.py                  # Textual TUI application
    ├── cli.py                  # Click CLI commands
    ├── config.py               # Configuration management
    ├── attacks/
    │   ├── base.py             # Base attack class
    │   ├── arp_spoof.py        # ARP spoofing
    │   ├── dns_spoof.py        # DNS spoofing
    │   └── dhcp_spoof.py       # DHCP spoofing
    ├── utils/
    │   ├── network.py          # Network utilities
    │   └── packets.py          # Packet crafting
    └── ui/
        ├── styles.tcss         # Textual CSS theme
        └── screens/            # TUI screens
```

---

## 🧪 Testing

**IMPORTANT:** Only test on networks you own or have authorization to test.

### Recommended Setup
- Virtual machines (VirtualBox, VMware)
- Docker containers on isolated network
- Physical lab with dedicated hardware

### Basic Tests
```bash
# Verify installation
pypathfinder --version

# Test CLI help
pypathfinder --help
pypathfinder arp-spoof --help
pypathfinder dns-spoof --help
pypathfinder dhcp-spoof --help

# List interfaces
pypathfinder scan --list-interfaces
```

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests and linting
5. Submit a pull request

---

## 📜 License

MIT License - See [LICENSE](LICENSE) for details.

---

## 🙏 Acknowledgments

- [Scapy](https://scapy.net/) - Powerful packet manipulation
- [Textual](https://textual.textualize.io/) - Beautiful TUI framework
- [Rich](https://rich.readthedocs.io/) - Terminal formatting
- [Click](https://click.palletsprojects.com/) - CLI framework

---

**Built with ❤️ for security education**
