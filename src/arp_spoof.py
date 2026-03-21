from scapy.layers.l2 import Ether, ARP, Packet
from scapy.sendrecv import send, srp

from ipaddress import IPv4Address

def send_arp_broadcast(ip: IPv4Address) -> None:
    pkt: Packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, pdst=str(ip))

    ans, unans = srp(pkt, timeout=2, verbose=False)

    for sent, received in ans:
        print(sent.psrc)




