"""
Packet crafting helpers for pyPathfinder.

Provides common packet construction patterns using Scapy.
"""

from scapy.all import (
    ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, Ether, IP, UDP,
    RandMAC, RandShort
)


def build_arp_response(
    src_mac: str,
    src_ip: str, 
    dst_mac: str,
    dst_ip: str
) -> Ether:
    """
    Build an ARP response packet.
    
    Args:
        src_mac: Source MAC address (attacker's MAC)
        src_ip: IP address to impersonate
        dst_mac: Destination MAC address (victim's MAC)
        dst_ip: Destination IP address (victim's IP)
    
    Returns:
        Ether/ARP packet ready to send
    """
    return Ether(dst=dst_mac, src=src_mac) / ARP(
        op=2,  # is-at (response)
        hwsrc=src_mac,
        psrc=src_ip,
        hwdst=dst_mac,
        pdst=dst_ip
    )


def build_arp_request(target_ip: str, src_ip: str = None, src_mac: str = None) -> Ether:
    """
    Build an ARP request packet.
    
    Args:
        target_ip: IP address to query
        src_ip: Source IP (optional)
        src_mac: Source MAC (optional)
    
    Returns:
        Ether/ARP broadcast packet
    """
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    if src_mac:
        ether.src = src_mac
    
    arp = ARP(pdst=target_ip, op=1)  # who-has (request)
    if src_ip:
        arp.psrc = src_ip
    
    return ether / arp


def build_dns_response(
    query_packet,
    spoofed_ip: str
) -> IP:
    """
    Build a spoofed DNS response from a captured query.
    
    Args:
        query_packet: Original DNS query packet (IP layer)
        spoofed_ip: IP address to return in the response
    
    Returns:
        IP/UDP/DNS response packet
    """
    # Extract query details
    dns_query = query_packet[DNS]
    qname = dns_query.qd.qname
    
    # Build response
    response = IP(dst=query_packet[IP].src, src=query_packet[IP].dst) / \
               UDP(dport=query_packet[UDP].sport, sport=53) / \
               DNS(
                   id=dns_query.id,
                   qr=1,  # Response
                   aa=1,  # Authoritative
                   qd=dns_query.qd,
                   an=DNSRR(
                       rrname=qname,
                       ttl=300,
                       rdata=spoofed_ip
                   )
               )
    
    return response


def build_dhcp_discover(src_mac: str = None) -> Ether:
    """
    Build a DHCP Discover packet.
    
    Args:
        src_mac: Source MAC or random if None
    
    Returns:
        DHCP Discover packet
    """
    if not src_mac:
        src_mac = str(RandMAC())
    
    return Ether(dst="ff:ff:ff:ff:ff:ff", src=src_mac) / \
           IP(src="0.0.0.0", dst="255.255.255.255") / \
           UDP(sport=68, dport=67) / \
           BOOTP(
               chaddr=bytes.fromhex(src_mac.replace(":", "")),
               xid=int(RandShort())
           ) / \
           DHCP(options=[
               ("message-type", "discover"),
               "end"
           ])


def build_dhcp_offer(
    client_mac: str,
    offered_ip: str,
    server_ip: str,
    gateway: str,
    dns_server: str,
    lease_time: int = 86400,
    xid: int = None
) -> Ether:
    """
    Build a DHCP Offer packet.
    
    Args:
        client_mac: Client's MAC address
        offered_ip: IP address to offer
        server_ip: DHCP server IP
        gateway: Default gateway
        dns_server: DNS server IP
        lease_time: Lease duration in seconds
        xid: Transaction ID (random if None)
    
    Returns:
        DHCP Offer packet
    """
    if xid is None:
        xid = int(RandShort())
    
    return Ether(dst=client_mac, src=get_if_hwaddr(conf.iface)) / \
           IP(src=server_ip, dst="255.255.255.255") / \
           UDP(sport=67, dport=68) / \
           BOOTP(
               op=2,  # Reply
               yiaddr=offered_ip,
               siaddr=server_ip,
               chaddr=bytes.fromhex(client_mac.replace(":", "")),
               xid=xid
           ) / \
           DHCP(options=[
               ("message-type", "offer"),
               ("server_id", server_ip),
               ("lease_time", lease_time),
               ("subnet_mask", "255.255.255.0"),
               ("router", gateway),
               ("name_server", dns_server),
               "end"
           ])


def build_dhcp_ack(
    client_mac: str,
    assigned_ip: str,
    server_ip: str,
    gateway: str,
    dns_server: str,
    lease_time: int = 86400,
    xid: int = None
) -> Ether:
    """
    Build a DHCP ACK packet.
    
    Args:
        client_mac: Client's MAC address
        assigned_ip: IP address being assigned
        server_ip: DHCP server IP
        gateway: Default gateway
        dns_server: DNS server IP
        lease_time: Lease duration in seconds
        xid: Transaction ID
    
    Returns:
        DHCP ACK packet
    """
    from scapy.all import conf, get_if_hwaddr
    
    if xid is None:
        xid = int(RandShort())
    
    return Ether(dst=client_mac, src=get_if_hwaddr(conf.iface)) / \
           IP(src=server_ip, dst="255.255.255.255") / \
           UDP(sport=67, dport=68) / \
           BOOTP(
               op=2,
               yiaddr=assigned_ip,
               siaddr=server_ip,
               chaddr=bytes.fromhex(client_mac.replace(":", "")),
               xid=xid
           ) / \
           DHCP(options=[
               ("message-type", "ack"),
               ("server_id", server_ip),
               ("lease_time", lease_time),
               ("subnet_mask", "255.255.255.0"),
               ("router", gateway),
               ("name_server", dns_server),
               "end"
           ])
