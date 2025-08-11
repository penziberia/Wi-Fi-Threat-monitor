import socket
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

# List of ports often targeted or exploited
DANGEROUS_PORTS = [21, 22, 23, 25, 53, 80, 139, 445, 3306, 3389, 5900]

def get_local_subnet():


    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 1))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = '127.0.0.1'
    finally:
        s.close()

    ip_parts = local_ip.split('.')
    ip_parts[-1] = '0'
    subnet = '.'.join(ip_parts) + '/24'
    print(f"Local subnet detected: {subnet}")
    return subnet

def is_mac_vendor_suspicious(mac_address):
    """
    Detects suspicious MAC addresses based on prefix.
    """
    suspicious_prefixes = [
        '00:00:00',
        'DE:AD:BE',
        'AA:BB:CC',
        '12:34:56',
        '02:'
    ]
    mac_upper = mac_address.upper()
    return any(mac_upper.startswith(prefix) for prefix in suspicious_prefixes)

def scan_network(ip_range):

    print(f"Scanning network range: {ip_range}")
    arp_request = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp_request

    answered, _ = srp(packet, timeout=3, verbose=0)
    devices = []
    print(f"Devices discovered: {len(answered)}")
    for _, received in answered:
        mac = received.hwsrc
        spoofed = is_mac_vendor_suspicious(mac)
        print(f"  IP: {received.psrc}, MAC: {mac}, Suspicious: {spoofed}")
        devices.append({
            'ip': received.psrc,
            'mac': mac,
            'spoofed_mac': spoofed
        })
    return devices

def scan_ports(ip, ports):

    print(f"Scanning ports on {ip}...")
    open_ports = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            result = sock.connect_ex((ip, port))
            if result == 0:
                print(f"  Port {port} is OPEN on {ip}")
                open_ports.append(port)
    if not open_ports:
        print(f"  No open ports found on {ip}")
    return open_ports
