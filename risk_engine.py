def is_mac_vendor_suspicious(mac_address):
    """
    Checks if the MAC address starts with a known suspicious prefix.
    You can expand this list based on real-world rogue vendors or common spoofed prefixes.
    """
    suspicious_prefixes = [
        '00:00:00',  # Common for spoofed MACs
        'DE:AD:BE',  # Joke/spoofed range
        'AA:BB:CC',  # Generic placeholder
        '12:34:56',  # Randomized MACs
        '02:'        # Locally administered MACs
    ]

    mac_upper = mac_address.upper()
    return any(mac_upper.startswith(prefix) for prefix in suspicious_prefixes)


def evaluate_device_risk(device_info, data_spike_threshold=50):
    """
    Evaluates device risk based on:
    1. Risky open ports
    2. High data usage (sent/received > threshold)
    3. Suspicious MAC vendor
    """
    flags = 0
    reasons = []

    # 1. Check for risky open ports
    if device_info.get('risky_ports'):
        flags += 1
        reasons.append("Risky ports open")

    # 2. Check for high traffic
    sent_mb = device_info.get('bytes_sent', 0) / (1024 * 1024)
    recv_mb = device_info.get('bytes_received', 0) / (1024 * 1024)
    if sent_mb > data_spike_threshold or recv_mb > data_spike_threshold:
        flags += 1
        reasons.append("Data spike detected")

    # 3. Check for suspicious MAC vendor
    if is_mac_vendor_suspicious(device_info.get('mac', '')):
        flags += 1
        reasons.append("Suspicious MAC prefix")

    # Assign risk level based on flags
    if flags >= 2:
        risk = 'HIGH'
    elif flags == 1:
        risk = 'MEDIUM'
    else:
        risk = 'LOW'

    return {
        "risk_level": risk,
        "reasons": reasons
    }
