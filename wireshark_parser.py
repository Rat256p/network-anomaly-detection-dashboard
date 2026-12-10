import csv
import io
import re
from typing import List, Dict, Any

PORT_RE = re.compile(r'(\d+)\s*(?:→|->)\s*(\d+)')

def parse(text: str) -> List[Dict[str, Any]]:
    """
    Parses Wireshark and tshark CSV export files.
    Extracts source/destination IP, source/destination ports, protocol, packet length,
    and info strings. Applies security heuristics to detect malicious probes,
    administrative reconnaissance, port scans, and TCP anomalies.
    """
    if not text:
        return []

    rows = []
    reader = csv.DictReader(io.StringIO(text.strip()))

    for r in reader:
        # Flexible column retrieval
        src = r.get("Source") or r.get("source") or r.get("src") or r.get("Source IP") or r.get("ip.src")
        dst = r.get("Destination") or r.get("destination") or r.get("dst") or r.get("Destination IP") or r.get("ip.dst")
        proto = (r.get("Protocol") or r.get("protocol") or r.get("proto") or "TCP").upper()
        info = (r.get("Info") or r.get("info") or "").strip()
        info_lower = info.lower()

        # Source / Destination Port
        src_port = r.get("Source Port") or r.get("source_port") or r.get("sport") or r.get("tcp.srcport") or r.get("udp.srcport")
        dst_port = r.get("Destination Port") or r.get("destination_port") or r.get("dport") or r.get("tcp.dstport") or r.get("udp.dstport")

        if not src_port or not dst_port:
            port_match = PORT_RE.search(info)
            if port_match:
                if not src_port:
                    src_port = port_match.group(1)
                if not dst_port:
                    dst_port = port_match.group(2)

        sp = int(src_port) if src_port and str(src_port).isdigit() else None
        dp = int(dst_port) if dst_port and str(dst_port).isdigit() else None

        # 1. High-severity attack signatures & exploit keywords
        is_exploit = any(x in info_lower for x in [
            "syn flood", "port scan", "malicious", "exploit", "trojan", "backdoor",
            "overflow", "injection", "shellcode", "rce", "c2", "eternalblue", "struts"
        ])

        # 2. Web Application & Administrative probing (e.g. GET /admin/login.php)
        is_web_probe = any(x in info_lower for x in [
            "/admin", "login.php", "wp-login", "wp-admin", ".env", "etc/passwd",
            "cmd.exe", "cgi-bin", "phpmyadmin", "<script", "union select"
        ])

        # 3. Port Scanning / Service Enumeration on sensitive service ports (SMB 445, 139, RDP 3389, SSH 22, 23)
        is_port_scan = (
            dp in (445, 139, 135, 3389, 22, 23, 4444) and
            any(x in info_lower for x in ["connection refused", "[tcp rst", "[rst", "reset", "refused"])
        ) or "connection refused" in info_lower

        # 4. TCP Protocol Anomalies / Retransmissions
        is_tcp_anomaly = any(x in info_lower for x in [
            "spurious retransmission", "retransmission", "dup ack",
            "out-of-order", "zero window", "window full"
        ])

        if is_exploit:
            prediction = "MALICIOUS"
            risk_level = "CRITICAL"
            category = "Exploit / Malicious Attack"
            alert_message = f"Wireshark Alert: {info}"
        elif is_web_probe:
            prediction = "MALICIOUS"
            risk_level = "HIGH"
            category = "Web Application Reconnaissance"
            alert_message = f"Web Reconnaissance Probe Detected: {info}"
        elif is_port_scan:
            prediction = "MALICIOUS"
            risk_level = "HIGH"
            category = "Port Scan / Service Enumeration"
            alert_message = f"Service Scan / Probe Refused: {info}"
        elif is_tcp_anomaly:
            prediction = "NORMAL"
            risk_level = "MEDIUM"
            category = "TCP Protocol Anomaly"
            alert_message = f"TCP Anomaly Observed: {info}"
        else:
            prediction = "NORMAL"
            risk_level = "LOW"
            category = "Normal Traffic"
            alert_message = info or "Packet Export Observation"

        rows.append({
            "source": "wireshark",
            "source_ip": src,
            "destination_ip": dst,
            "source_port": sp,
            "destination_port": dp,
            "protocol": proto.lower(),
            "event_type": "packet_export",
            "prediction": prediction,
            "risk_level": risk_level,
            "attack_category": category,
            "alert_message": alert_message
        })

    return rows
