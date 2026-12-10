import json
from typing import List, Dict, Any

def parse(text: str) -> List[Dict[str, Any]]:
    """
    Parses Suricata EVE JSON output files.
    Supports:
      1. Standard multi-line JSON arrays [ { ... }, { ... } ]
      2. Newline-delimited JSON (NDJSON / JSON lines)
      3. Concatenated JSON records
    Extracts timestamps, endpoints, protocols, signatures, alert categories,
    and maps severity to normalized risk levels.
    """
    if not text:
        return []
    text = text.strip()
    records = []

    # 1. First attempt: Parse entire text as a single JSON array or object
    try:
        data = json.loads(text)
        if isinstance(data, list):
            records = [item for item in data if isinstance(item, dict)]
        elif isinstance(data, dict):
            records = [data]
    except Exception:
        pass

    # 2. Second attempt: Parse as newline-delimited JSON (EVE NDJSON)
    if not records:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    records.append(item)
            except Exception:
                continue

    # 3. Third attempt: Scan and extract all JSON objects if formatted or concatenated
    if not records:
        decoder = json.JSONDecoder()
        idx = 0
        while idx < len(text):
            brace_pos = text.find('{', idx)
            if brace_pos == -1:
                break
            try:
                obj, end_idx = decoder.raw_decode(text[brace_pos:])
                if isinstance(obj, dict):
                    records.append(obj)
                idx = brace_pos + max(end_idx, 1)
            except Exception:
                idx = brace_pos + 1

    out = []
    for d in records:
        alert_info = d.get("alert") or {}
        event_type = d.get("event_type", "alert")
        category = alert_info.get("category", "")
        signature = alert_info.get("signature", "")
        severity = alert_info.get("severity")
        action = alert_info.get("action", d.get("action", ""))

        # Determine severity and risk level (Suricata severity: 1=highest, 2=high, 3=medium, 4=low)
        if severity == 1:
            risk = "CRITICAL"
        elif severity == 2:
            risk = "HIGH"
        elif severity == 3 or alert_info:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        # Determine if malicious or normal
        is_malicious = bool(alert_info) or action == "blocked" or risk in ("CRITICAL", "HIGH")
        prediction = "MALICIOUS" if is_malicious else "NORMAL"

        # Construct informative alert message
        if signature:
            alert_message = f"{signature}" + (f" [{category}]" if category else "")
        elif alert_info:
            alert_message = f"Suricata Alert: {category or 'Threat Detected'}"
        else:
            alert_message = f"Suricata {event_type.upper()} Event"

        src_port = d.get("src_port")
        dest_port = d.get("dest_port")

        out.append({
            "source": "suricata",
            "source_ip": d.get("src_ip"),
            "destination_ip": d.get("dest_ip"),
            "source_port": int(src_port) if src_port is not None and str(src_port).isdigit() else None,
            "destination_port": int(dest_port) if dest_port is not None and str(dest_port).isdigit() else None,
            "protocol": (d.get("proto") or "tcp").lower(),
            "event_type": event_type,
            "prediction": prediction,
            "risk_level": risk,
            "attack_category": category or ("Suricata Alert" if alert_info else "Network Event"),
            "alert_message": alert_message
        })

    return out
