"""Live packet capture using Scapy/Npcap.

The capture layer deliberately selects an interface that has a usable IPv4
address. On Windows this prevents inactive NPF adapters such as
"Local Area Connection*" from being selected merely because they appear first
in Scapy's interface list.
"""

import threading
import time

from backend.live.flow import FlowTable


def extract_sni_from_payload(payload: bytes) -> str | None:
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 43
        if pos >= len(payload): return None
        session_id_len = payload[pos]
        pos += 1 + session_id_len
        if pos + 2 >= len(payload): return None
        cipher_len = int.from_bytes(payload[pos:pos+2], 'big')
        pos += 2 + cipher_len
        if pos + 2 >= len(payload): return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 >= len(payload): return None
        ext_total_len = int.from_bytes(payload[pos:pos+2], 'big')
        pos += 2
        ext_end = pos + ext_total_len
        while pos + 4 <= min(ext_end, len(payload)):
            ext_type = int.from_bytes(payload[pos:pos+2], 'big')
            ext_len = int.from_bytes(payload[pos+2:pos+4], 'big')
            pos += 4
            if ext_type == 0:
                if pos + 5 <= len(payload):
                    name_type = payload[pos+2]
                    name_len = int.from_bytes(payload[pos+3:pos+5], 'big')
                    if name_type == 0 and pos + 5 + name_len <= len(payload):
                        return payload[pos+5:pos+5+name_len].decode('utf-8', errors='ignore')
                break
            pos += ext_len
    except Exception:
        pass
    return None

def extract_http_host_from_payload(payload: bytes) -> str | None:
    try:
        if payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"CONNECT ")):
            lines = payload.split(b"\r\n")
            for line in lines:
                if line.lower().startswith(b"host:"):
                    host = line.split(b":", 1)[1].strip().decode("utf-8", errors="ignore")
                    if ":" in host and not host.endswith("]"):
                        host = host.split(":")[0]
                    return host
    except Exception:
        pass
    return None


class LiveCapture:
    def __init__(self, callback, iface=None, bpf="ip", flow_timeout=15, error_callback=None):
        self.callback = callback
        self.iface = iface
        self.bpf = bpf
        self.table = FlowTable(flow_timeout)
        self.running = False
        self.thread = None
        self.error_callback = error_callback
        self.error = None
        self.packet_count = 0
        self.flow_count = 0
        self.resolved_interface = None

    @staticmethod
    def _usable_ipv4(iface):
        ip = str(getattr(iface, "ip", "") or "")
        return bool(ip and ip != "127.0.0.1" and not ip.startswith("169.254."))

    def _resolve_interface(self):
        from scapy.all import conf

        if self.iface:
            requested = str(self.iface).strip()
            for key, iface in conf.ifaces.items():
                key_s = str(key)
                name = str(getattr(iface, "name", "") or "")
                network_name = str(getattr(iface, "network_name", "") or "")
                matches = requested.lower() in {key_s.lower(), name.lower(), network_name.lower()}
                if matches and self._usable_ipv4(iface):
                    return key_s

        candidates = []
        for key, iface in conf.ifaces.items():
            name = str(getattr(iface, "name", "") or "")
            if self._usable_ipv4(iface) and "loopback" not in name.lower():
                candidates.append((str(key), iface))

        if not candidates:
            raise RuntimeError("No active network interface with a usable IPv4 address was found. Start Wi-Fi/Ethernet and verify Npcap is installed.")

        return candidates[0][0]

    def start(self):
        from scapy.all import sniff, IP, TCP, UDP, Raw

        self.error = None
        self.packet_count = 0
        self.flow_count = 0
        self.running = True

        def worker():
            try:
                capture_iface = self._resolve_interface()
                self.resolved_interface = capture_iface
                print(f"[LIVE CAPTURE] Using interface: {capture_iface}")

                last_expire = time.time()

                def on_packet(pkt):
                    if not self.running or not pkt.haslayer(IP):
                        return
                    self.packet_count += 1
                    ip = pkt[IP]
                    if pkt.haslayer(TCP):
                        proto = "tcp"; sp = int(pkt[TCP].sport); dp = int(pkt[TCP].dport)
                    elif pkt.haslayer(UDP):
                        proto = "udp"; sp = int(pkt[UDP].sport); dp = int(pkt[UDP].dport)
                    else:
                        proto = str(ip.proto); sp = 0; dp = 0
                    length = len(pkt)
                    ttl = int(getattr(ip, "ttl", 64))
                    ts = float(getattr(pkt, "time", time.time()))
                    flow = self.table.add_packet(ip.src, sp, ip.dst, dp, proto, length, ttl, ts)

                    if pkt.haslayer(Raw) and flow:
                        try:
                            payload = bytes(pkt[Raw])
                            domain_cand = extract_sni_from_payload(payload) or extract_http_host_from_payload(payload)
                            if domain_cand:
                                flow.domain = domain_cand
                        except Exception:
                            pass

                while self.running:
                    sniff(iface=capture_iface, filter=self.bpf, prn=on_packet, store=False, timeout=1)
                    now = time.time()
                    if now - last_expire >= 1:
                        expired = self.table.expire(now)
                        for flow in expired:
                            self.flow_count += 1
                            self.callback(flow)
                        last_expire = now

                for flow in self.table.expire(time.time() + self.table.timeout + 1):
                    self.flow_count += 1
                    self.callback(flow)

            except Exception as exc:
                self.error = str(exc)
                print(f"[LIVE CAPTURE ERROR] {type(exc).__name__}: {exc}")
                if self.error_callback:
                    self.error_callback(exc)
            finally:
                self.running = False

        self.thread = threading.Thread(target=worker, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
