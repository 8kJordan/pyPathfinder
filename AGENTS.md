# AGENTS.md - AI Agent Briefing Document

> **Purpose**: This document provides context for AI agents working on pyPathfinder.
> Update this document when you encounter new issues or discover helpful patterns.

---

## Project Overview

**pyPathfinder** is a Python-based Man-in-the-Middle (MITM) attack tool with:
- Modern TUI (Terminal User Interface) using Textual
- CLI commands using Click
- Attack modules: ARP spoofing, DNS spoofing, DHCP spoofing

**Primary Use Case**: Educational tool for security engineers to understand network vulnerabilities.

---

## Tech Stack

| Component | Library | Purpose |
|-----------|---------|---------|
| Packet manipulation | `scapy` | Craft/send/sniff network packets |
| TUI framework | `textual` | Modern terminal UI with widgets |
| Terminal formatting | `rich` | Colors, tables, styled output |
| CLI framework | `click` | Command-line argument parsing |
| Network interfaces | `netifaces` | Get interface IP/MAC addresses |

---

## Project Structure

```
pyPathfinder/
├── pyproject.toml              # Package config (setuptools)
├── src/pypathfinder/
│   ├── __init__.py             # Package init, version, disclaimer
│   ├── __main__.py             # Entry point (banner, privilege check)
│   ├── app.py                  # Textual App class
│   ├── cli.py                  # Click CLI commands
│   ├── config.py               # Dataclasses for configuration
│   ├── attacks/
│   │   ├── base.py             # BaseAttack ABC
│   │   ├── arp_spoof.py        # ARP cache poisoning
│   │   ├── dns_spoof.py        # DNS response spoofing
│   │   └── dhcp_spoof.py       # Rogue DHCP / starvation
│   ├── utils/
│   │   ├── network.py          # Interface detection, ARP scanning
│   │   └── packets.py          # Scapy packet builders
│   └── ui/
│       ├── styles.tcss         # Textual CSS theme
│       └── screens/            # TUI screen components
└── .venv/                      # Virtual environment (DO NOT COMMIT)
```

---

## Best Practices

### 1. Virtual Environment
Always use the project's venv, never install to global Python:
```bash
source .venv/bin/activate
pip install -e .
```

### 2. Running with Sudo
Raw socket operations require root. Use the venv Python:
```bash
sudo .venv/bin/pypathfinder
```

### 3. Python Compatibility
- Use `from __future__ import annotations` for type hints in Python 3.8/3.9
- Avoid `list[str]` syntax without the future import (use `List[str]` or the import)

### 4. Textual CSS Limitations
Textual uses its own CSS subset. **NOT SUPPORTED**:
- `@keyframes` / animations
- `border-radius`
- `box-shadow`
- `transition`
- Most pseudo-elements

Always test CSS changes by running the TUI.

### 5. Scapy Patterns
- Use `send()` for Layer 3 (IP), `sendp()` for Layer 2 (Ethernet)
- Always set `verbose=False` to suppress output
- Use `srp()` for send-receive at Layer 2 (ARP)

---

## Known Issues & Resolutions

### Issue: Textual CSS `@keyframes` not supported
**Error**: `Expected selector or end of file (found '@keyframes...')`
**Resolution**: Remove all `@keyframes` blocks. Textual doesn't support CSS animations.

### Issue: Textual CSS `border-radius` not supported  
**Error**: `Invalid CSS property 'border-radius'`
**Resolution**: Remove `border-radius` properties. Terminal cells are rectangular.

### Issue: Click `-h` not recognized for help
**Error**: `Error: No such option: -h`
**Resolution**: Click uses `--help` by default. To enable `-h`, add to the command decorator:
```python
@click.command(context_settings={"help_option_names": ["-h", "--help"]})
```

### Issue: pip installs to global Python
**Symptom**: Packages installed outside venv, or `command not found` after install
**Resolution**: Always use `.venv/bin/pip` or activate venv first:
```bash
source .venv/bin/activate
pip install -e .
```

### Issue: Python version mismatch
**Error**: `Package requires Python >=3.10 but you have 3.8`
**Resolution**: Update `requires-python` in pyproject.toml and add `from __future__ import annotations` to files using modern type hints.

---

## Future Issues Log

> Add new issues below as you encounter them.

### Issue: [Title]
**Date**: YYYY-MM-DD  
**Error**: [Error message]  
**Resolution**: [How you fixed it]

---

## Development Commands

```bash
# Setup
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# Run TUI
pypathfinder

# Run CLI commands
pypathfinder --help
pypathfinder scan --list-interfaces
sudo .venv/bin/pypathfinder arp-spoof -t <target> -g <gateway>

# Test specific module
python -c "from pypathfinder.attacks.arp_spoof import ARPSpoofer; print('OK')"
```

---

## Testing Notes

⚠️ **IMPORTANT**: Only test on networks you own or have authorization to test.

Recommended test environments:
- VirtualBox/VMware with isolated virtual network
- Docker containers on bridge network
- Physical lab with dedicated hardware
