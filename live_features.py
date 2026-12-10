"""Feature schema shared by training and live flow inference.
The selected features are directly or reasonably derived from packet flows.
"""
LIVE_NUMERIC = [
    "dur","spkts","dpkts","sbytes","dbytes","rate",
    "sttl","dttl","sload","dload","sinpkt","dinpkt","smean","dmean",
    "is_sm_ips_ports"
]
LIVE_CATEGORICAL = ["proto","service","state"]
LIVE_FEATURES = LIVE_NUMERIC + LIVE_CATEGORICAL

PORT_SERVICE = {
    20:"ftp-data",21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"dns",67:"dhcp",68:"dhcp",
    80:"http",110:"pop3",119:"nntp",123:"ntp",143:"imap",161:"snmp",443:"https",465:"smtp",
    587:"smtp",993:"imap",995:"pop3",3306:"mysql",3389:"rdp",8080:"http"
}

def service_from_port(port): return PORT_SERVICE.get(int(port or 0), "-")
