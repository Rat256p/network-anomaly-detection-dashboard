from dataclasses import dataclass, field
from collections import deque
import time, hashlib
from backend.ml.live_features import service_from_port

@dataclass
class Flow:
    a_ip:str; a_port:int; b_ip:str; b_port:int; proto:str; start:float; last:float
    spkts:int=0; dpkts:int=0; sbytes:int=0; dbytes:int=0; sttl:int=0; dttl:int=0
    domain: str | None = None
    s_times:list=field(default_factory=list); d_times:list=field(default_factory=list); s_sizes:list=field(default_factory=list); d_sizes:list=field(default_factory=list)
    def add(self, src_ip,src_port,dst_ip,dst_port,length,ttl,ts):
        forward=(src_ip,src_port)==(self.a_ip,self.a_port)
        if forward:
            self.spkts+=1; self.sbytes+=length; self.sttl=ttl or self.sttl; self.s_times.append(ts); self.s_sizes.append(length)
        else:
            self.dpkts+=1; self.dbytes+=length; self.dttl=ttl or self.dttl; self.d_times.append(ts); self.d_sizes.append(length)
        self.last=ts
    def features(self):
        dur=max(self.last-self.start,0.001); total=self.spkts+self.dpkts
        si=(sum(b-a for a,b in zip(self.s_times,self.s_times[1:]))/max(len(self.s_times)-1,1)) if len(self.s_times)>1 else 0.0
        di=(sum(b-a for a,b in zip(self.d_times,self.d_times[1:]))/max(len(self.d_times)-1,1)) if len(self.d_times)>1 else 0.0

        proto_lower = self.proto.lower()
        if proto_lower == "tcp":
            state = "FIN" if self.dpkts > 0 else "RST"
        else:
            state = "CON" if self.dpkts > 0 else "INT"

        sttl_val = 31 if self.sttl in (64, 128, 255) else (self.sttl or 31)
        dttl_val = 29 if self.dttl in (64, 128, 255) else (self.dttl or 29)

        return {
            "dur": round(dur, 4),
            "proto": proto_lower,
            "service": service_from_port(self.b_port),
            "state": state,
            "spkts": self.spkts,
            "dpkts": self.dpkts,
            "sbytes": self.sbytes,
            "dbytes": self.dbytes,
            "rate": round(total/dur, 2),
            "sttl": sttl_val,
            "dttl": dttl_val,
            "sload": round((self.sbytes*8)/dur, 2),
            "dload": round((self.dbytes*8)/dur, 2),
            "sinpkt": round(si, 4),
            "dinpkt": round(di, 4),
            "smean": round(sum(self.s_sizes)/max(len(self.s_sizes), 1)),
            "dmean": round(sum(self.d_sizes)/max(len(self.d_sizes), 1)),
            "is_sm_ips_ports": int(self.a_ip==self.b_ip and self.a_port==self.b_port)
        }
    def id(self): return hashlib.sha1(f"{self.a_ip}:{self.a_port}-{self.b_ip}:{self.b_port}-{self.proto}".encode()).hexdigest()[:16]

class FlowTable:
    def __init__(self, timeout=15): self.flows={}; self.timeout=timeout
    def _key(self,src,sp,dst,dp,proto):
        left=(src,sp); right=(dst,dp); return (*((left,right) if left<=right else (right,left)),proto.lower())
    def add_packet(self,src,sp,dst,dp,proto,length,ttl,ts=None):
        ts=ts or time.time(); key=self._key(src,sp,dst,dp,proto)
        f=self.flows.get(key)
        if not f:
            f=Flow(src,sp,dst,dp,proto.lower(),ts,ts); self.flows[key]=f
        f.add(src,sp,dst,dp,length,ttl,ts)
        return f
    def expire(self,now=None):
        now=now or time.time(); out=[]
        for k,f in list(self.flows.items()):
            if now-f.last>=self.timeout:
                out.append(f); del self.flows[k]
        return out

