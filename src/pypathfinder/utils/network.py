"""
Network utilities for pyPathfinder.

Provides functions for interface detection, IP/MAC resolution, 
network scanning, and IP forwarding control.
"""

from __future__ import annotations

import os
import platform
import socket
import subprocess
from typing import Optional

from rich.console import Console
from scapy.all import ARP, Ether, srp, conf, get_if_list, get_if_addr, get_if_hwaddr

console = Console()


def get_interfaces() -> list[str]:
    """Get list of available network interfaces."""
    try:
        return get_if_list()
    except Exception:
        return []


def get_default_interface() -> str:
    """Get the default network interface."""
    try:
        # Try to get the interface used for default route
        return conf.iface
    except Exception:
        interfaces = get_interfaces()
        # Filter out loopback and virtual interfaces
        for iface in interfaces:
            if iface not in ("lo", "lo0") and not iface.startswith(("veth", "docker", "br-")):
                return iface
        return interfaces[0] if interfaces else ""


def get_interface_info(interface: str) -> dict:
    """
    Get information about a network interface.
    
    Returns:
        dict with keys: ip, mac, netmask
    """
    info = {"ip": "", "mac": "", "netmask": ""}
    
    try:
        info["ip"] = get_if_addr(interface)
        info["mac"] = get_if_hwaddr(interface)
    except Exception:
        pass
    
    # Get netmask using netifaces if available
    try:
        import netifaces
        addrs = netifaces.ifaddresses(interface)
        if netifaces.AF_INET in addrs:
            info["netmask"] = addrs[netifaces.AF_INET][0].get("netmask", "")
            if not info["ip"]:
                info["ip"] = addrs[netifaces.AF_INET][0].get("addr", "")
        if netifaces.AF_LINK in addrs:
            if not info["mac"]:
                info["mac"] = addrs[netifaces.AF_LINK][0].get("addr", "")
    except ImportError:
        pass
    except Exception:
        pass
    
    return info


def get_mac(ip: str, interface: str = "", timeout: float = 2.0) -> Optional[str]:
    """
    Resolve IP address to MAC address using ARP.
    
    Args:
        ip: Target IP address
        interface: Network interface to use
        timeout: Timeout in seconds
    
    Returns:
        MAC address string or None if not found
    """
    try:
        arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
        if interface:
            answered, _ = srp(arp_request, iface=interface, timeout=timeout, verbose=False)
        else:
            answered, _ = srp(arp_request, timeout=timeout, verbose=False)
        
        if answered:
            return answered[0][1].hwsrc
    except Exception as e:
        console.print(f"[dim]Error resolving MAC for {ip}: {e}[/dim]")
    
    return None


def get_gateway() -> tuple[str, str]:
    """
    Get the default gateway IP and interface.
    
    Returns:
        Tuple of (gateway_ip, interface) or ("", "") if not found
    """
    system = platform.system().lower()
    
    try:
        if system == "darwin":  # macOS
            result = subprocess.run(
                ["route", "-n", "get", "default"],
                capture_output=True, text=True
            )
            for line in result.stdout.split("\n"):
                if "gateway:" in line:
                    gateway = line.split(":")[1].strip()
                    return (gateway, get_default_interface())
        
        elif system == "linux":
            result = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True, text=True
            )
            parts = result.stdout.split()
            if "via" in parts:
                idx = parts.index("via")
                gateway = parts[idx + 1]
                # Try to get interface too
                if "dev" in parts:
                    dev_idx = parts.index("dev")
                    return (gateway, parts[dev_idx + 1])
                return (gateway, get_default_interface())
        
        elif system == "windows":
            result = subprocess.run(
                ["route", "print", "0.0.0.0"],
                capture_output=True, text=True
            )
            for line in result.stdout.split("\n"):
                if "0.0.0.0" in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        return (parts[2], get_default_interface())
    except Exception:
        pass
    
    return ("", "")


def scan_network(network: str, interface: str = "", timeout: float = 3.0) -> list[dict]:
    """
    Scan a network for live hosts using ARP.
    
    Args:
        network: Network in CIDR notation (e.g., "192.168.1.0/24")
        interface: Network interface to use
        timeout: Timeout in seconds
    
    Returns:
        List of dicts with keys: ip, mac, vendor
    """
    hosts = []
    
    try:
        arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
        
        if interface:
            answered, _ = srp(arp_request, iface=interface, timeout=timeout, verbose=False)
        else:
            answered, _ = srp(arp_request, timeout=timeout, verbose=False)
        
        for sent, received in answered:
            mac = received.hwsrc
            hosts.append({
                "ip": received.psrc,
                "mac": mac,
                "vendor": get_mac_vendor(mac)
            })
        
        # Sort by IP address
        hosts.sort(key=lambda x: tuple(int(p) for p in x["ip"].split(".")))
        
    except Exception as e:
        console.print(f"[red]Error scanning network: {e}[/red]")
    
    return hosts


def get_mac_vendor(mac: str) -> str:
    """
    Get vendor name from MAC address OUI.
    
    This is a simplified version - a full implementation would use
    an OUI database for accurate vendor lookups.
    """
    # Common OUI prefixes (first 3 octets)
    oui_db = {
        "00:50:56": "VMware",
        "00:0c:29": "VMware",
        "08:00:27": "VirtualBox",
        "52:54:00": "QEMU/KVM",
        "00:1a:79": "Cisco",
        "00:1b:17": "Cisco",
        "d4:be:d9": "Apple",
        "3c:06:30": "Apple",
        "a4:83:e7": "Apple",
        "00:25:00": "Apple",
        "dc:a4:ca": "Apple",
        "b8:27:eb": "Raspberry Pi",
        "dc:a6:32": "Raspberry Pi",
        "e4:5f:01": "Raspberry Pi",
        "00:e0:4c": "Realtek",
        "00:1e:65": "Intel",
        "00:1f:3b": "Intel",
        "3c:fd:fe": "Intel",
        "00:26:b9": "Dell",
        "00:14:22": "Dell",
        "00:19:99": "Cisco",
        "00:1c:b3": "Apple",
        "f4:5c:89": "Apple",
    }
    
    mac_prefix = mac[:8].lower()
    return oui_db.get(mac_prefix, "Unknown")


def enable_ip_forwarding() -> bool:
    """
    Enable IP forwarding on the system.
    
    Returns:
        True if successful, False otherwise
    """
    system = platform.system().lower()
    
    try:
        if system == "linux":
            with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
                f.write("1")
            return True
        
        elif system == "darwin":  # macOS
            subprocess.run(
                ["sysctl", "-w", "net.inet.ip.forwarding=1"],
                check=True, capture_output=True
            )
            return True
        
        elif system == "windows":
            # Windows requires registry modification
            subprocess.run([
                "reg", "add",
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                "/v", "IPEnableRouter", "/t", "REG_DWORD", "/d", "1", "/f"
            ], check=True, capture_output=True)
            return True
            
    except Exception as e:
        console.print(f"[red]Failed to enable IP forwarding: {e}[/red]")
    
    return False


def disable_ip_forwarding() -> bool:
    """
    Disable IP forwarding on the system.
    
    Returns:
        True if successful, False otherwise
    """
    system = platform.system().lower()
    
    try:
        if system == "linux":
            with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
                f.write("0")
            return True
        
        elif system == "darwin":  # macOS
            subprocess.run(
                ["sysctl", "-w", "net.inet.ip.forwarding=0"],
                check=True, capture_output=True
            )
            return True
        
        elif system == "windows":
            subprocess.run([
                "reg", "add",
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                "/v", "IPEnableRouter", "/t", "REG_DWORD", "/d", "0", "/f"
            ], check=True, capture_output=True)
            return True
            
    except Exception as e:
        console.print(f"[red]Failed to disable IP forwarding: {e}[/red]")
    
    return False
