from datetime import datetime, timezone, timedelta
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, Boolean
from backend.db.database import Base

IST = timezone(timedelta(hours=5, minutes=30))

def get_ist_now():
    return datetime.now(IST)

class NetworkEvent(Base):
    __tablename__ = "network_events"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=get_ist_now)
    source = Column(String(40), default="live")
    source_ip = Column(String(64))
    destination_ip = Column(String(64))
    source_port = Column(Integer)
    destination_port = Column(Integer)
    protocol = Column(String(20))
    flow_id = Column(String(160), index=True)
    event_type = Column(String(40), default="flow")
    prediction = Column(String(30))
    attack_category = Column(String(80))
    anomaly_score = Column(Float)
    confidence = Column(Float)
    risk_level = Column(String(20))
    alert_message = Column(Text)
    model_name = Column(String(50))
    feature_json = Column(Text)

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True)
    event_id = Column(Integer)
    created_at = Column(DateTime, default=get_ist_now)
    severity = Column(String(20))
    message = Column(Text)
    acknowledged = Column(Boolean, default=False)

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(80), unique=True, index=True)
    password_hash = Column(String(255))
    role = Column(String(20), default="ANALYST")

