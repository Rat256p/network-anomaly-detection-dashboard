import re
from typing import List, Dict, Any

# Regex pattern for Snort fast alert format:
# Timestamp (optional) [**] [gid:sid:rev] Alert Message [**] [Classification: ...] [Priority: ...] {proto} src:sport -> dst:dport
# Also supports ICMP and IP protocols where ports are omitted (e.g. 192.168.1.88 -> 10.0.0.1)
SNORT_FAST_PAT = re.compile(
    r'(?:(?P<timestamp>\d{2}/\d{2}(?:-\d{2}:\d{2}:\d{2}(?:\.\d+)?)?)\s+)?'
    r'\[\*\*\]\s*\[(?P<rule_id>\d+:\d+:\d+)\]\s*(?P<msg>.*?)\s*\[\*\*\]'
    r'(?:\s*\[Classification:\s*(?P<classification>[^\]]+)\])?'
    r'(?:\s*\[Priority:\s*(?P<priority>\d+)\])?'
    r'(?:\s*\{(?P<proto>[^}]+)\})?'
    r'\s*(?P<src_ip>[0-9a-fA-F.:]+?)(?::(?P<src_port>\d+))?'
    r'\s*->\s*'
    r'(?P<dst_ip>[0-9a-fA-F.:]+?)(?::(?P<dst_port>\d+))?'
    r'(?:\s|$)'
)

SNORT_FALLBACK_PAT = re.compile(
    r'\[\*\*\]\s*(?:\[(?P<rule_id>[^\]]+)\]\s*)?(?P<msg>.*?)\s*\[\*\*\]'
    r'(?:.*?\{(?P<proto>[^}]+)\})?'
    r'\s*(?P<src_ip>[0-9a-fA-F.:]+?)(?::(?P<src_port>\d+))?'
    r'\s*->\s*'
    r'(?P<dst_ip>[0-9a-fA-F.:]+?)(?::(?P<dst_port>\d+))?'
)

def parse(text: str) -> List[Dict[str, Any]]:
    """
    Parses Snort alert logs (standard fast-alert and extended formats).
    Extracts timestamp, rule ID, alert signature, classification, priority,
    protocol, source IP/port, and destination IP/port.
    Correctly handles alerts without port numbers (e.g. ICMP packets).
    """
    if not text:
        return []
    out = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or not ('[**]' in line or 'Classification:' in line):
            continue

        m = SNORT_FAST_PAT.search(line)
        if not m:
            m = SNORT_FALLBACK_PAT.search(line)

        if m:
            d = m.groupdict()
            rule_id = d.get('rule_id') or '1:0:0'
            msg = (d.get('msg') or 'Snort Alert').strip()
            classification = (d.get('classification') or '').strip()
            p_val = d.get('priority')
            priority = int(p_val) if p_val and p_val.isdigit() else 2
            proto = (d.get('proto') or 'ip').lower()
            src_ip = d.get('src_ip')
            dst_ip = d.get('dst_ip')
            src_port = int(d['src_port']) if d.get('src_port') else (0 if proto in ('icmp', 'ip') else None)
            dst_port = int(d['dst_port']) if d.get('dst_port') else (0 if proto in ('icmp', 'ip') else None)

            # Map Snort Priority: Priority 1 -> CRITICAL, Priority 2 -> HIGH, Priority 3 -> MEDIUM, other -> LOW
            if priority <= 1:
                risk_level = "CRITICAL"
            elif priority == 2:
                risk_level = "HIGH"
            elif priority == 3:
                risk_level = "MEDIUM"
            else:
                risk_level = "LOW"

            alert_desc = f"[{rule_id}] {msg}"
            if classification:
                alert_desc += f" ({classification})"

            out.append({
                "source": "snort",
                "source_ip": src_ip,
                "source_port": src_port,
                "destination_ip": dst_ip,
                "destination_port": dst_port,
                "protocol": proto,
                "event_type": "ids_alert",
                "prediction": "MALICIOUS",
                "risk_level": risk_level,
                "attack_category": classification or "Intrusion Detection Alert",
                "alert_message": alert_desc
            })

    # If line-by-line found nothing, attempt regex finditer across full text
    if not out:
        for m in SNORT_FAST_PAT.finditer(text):
            d = m.groupdict()
            rule_id = d.get('rule_id') or '1:0:0'
            msg = (d.get('msg') or 'Snort Alert').strip()
            classification = (d.get('classification') or '').strip()
            p_val = d.get('priority')
            priority = int(p_val) if p_val and p_val.isdigit() else 2
            proto = (d.get('proto') or 'ip').lower()
            src_port = int(d['src_port']) if d.get('src_port') else 0
            dst_port = int(d['dst_port']) if d.get('dst_port') else 0
            risk_level = "CRITICAL" if priority <= 1 else "HIGH" if priority == 2 else "MEDIUM"
            alert_desc = f"[{rule_id}] {msg}" + (f" ({classification})" if classification else "")
            out.append({
                "source": "snort",
                "source_ip": d.get('src_ip'),
                "source_port": src_port,
                "destination_ip": d.get('dst_ip'),
                "destination_port": dst_port,
                "protocol": proto,
                "event_type": "ids_alert",
                "prediction": "MALICIOUS",
                "risk_level": risk_level,
                "attack_category": classification or "Intrusion Detection Alert",
                "alert_message": alert_desc
            })

    return out
