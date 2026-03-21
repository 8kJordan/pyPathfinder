from scapy.layers.l2 import Ether, ARP
from arp_spoof import send_arp_broadcast

pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, pdst="192.168.1.1")


pkt.show()

if __name__ == '__main__':
    print("Hello")
