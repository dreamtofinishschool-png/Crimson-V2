import ipaddress, socket
import psutil


def broadcast_addresses():
    """Every adapter's broadcast address, so VPN or virtual adapters don't hide the LAN."""
    targets = {"255.255.255.255"}
    for addresses in psutil.net_if_addrs().values():
        for a in addresses:
            if a.family == socket.AF_INET and a.netmask and not a.address.startswith("127."):
                net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
                if net.is_private and net.prefixlen < 31:
                    targets.add(str(net.broadcast_address))
    return sorted(targets)
