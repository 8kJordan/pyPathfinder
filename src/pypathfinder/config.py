"""
Configuration management for pyPathfinder.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
import json


@dataclass
class ARPSpoofConfig:
    """Configuration for ARP spoofing attack."""
    target_ip: str = ""
    gateway_ip: str = ""
    interface: str = ""
    interval: float = 1.0  # Seconds between ARP packets
    bidirectional: bool = True


@dataclass
class DNSSpoofConfig:
    """Configuration for DNS spoofing attack."""
    domains: list[str] = field(default_factory=list)
    redirect_ip: str = ""
    interface: str = ""
    use_regex: bool = False


@dataclass 
class DHCPSpoofConfig:
    """Configuration for DHCP spoofing attack."""
    interface: str = ""
    server_ip: str = ""
    dns_server: str = ""
    gateway: str = ""
    lease_time: int = 86400  # 24 hours
    mode: str = "rogue"  # "rogue" or "starvation"


@dataclass
class AppConfig:
    """Main application configuration."""
    default_interface: str = ""
    enable_ip_forwarding: bool = True
    log_packets: bool = False
    log_file: Optional[str] = None
    theme: str = "dark"
    
    arp_spoof: ARPSpoofConfig = field(default_factory=ARPSpoofConfig)
    dns_spoof: DNSSpoofConfig = field(default_factory=DNSSpoofConfig)
    dhcp_spoof: DHCPSpoofConfig = field(default_factory=DHCPSpoofConfig)
    
    @classmethod
    def load(cls, path: Path) -> "AppConfig":
        """Load configuration from JSON file."""
        if path.exists():
            with open(path) as f:
                data = json.load(f)
            return cls(**data)
        return cls()
    
    def save(self, path: Path):
        """Save configuration to JSON file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.__dict__, f, indent=2, default=lambda x: x.__dict__)


# Default config path
CONFIG_PATH = Path.home() / ".config" / "pypathfinder" / "config.json"
