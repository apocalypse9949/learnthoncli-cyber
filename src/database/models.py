from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Text
from sqlalchemy.orm import declarative_base, sessionmaker
from src.config import settings

Base = declarative_base()

class IOC(Base):
    __tablename__ = "iocs"
    
    id = Column(Integer, primary_key=True)
    value = Column(String, unique=True, index=True) # IP, Domain, URL, Hash
    type = Column(String) # ip, domain, url, sha256
    source = Column(String) # urlhaus, feodo, manual
    severity = Column(String) # low, medium, high, critical
    confidence = Column(Float, default=0.0)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    tags = Column(Text) # JSON list of tags (e.g. ["mitre:T1190"])
    
class Alert(Base):
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    ioc_value = Column(String)
    source_log = Column(Text) # The log line that triggered it
    rule_name = Column(String)
    risk_score = Column(Float)
    
engine = create_engine(settings.DATABASE_URL)
SessionLocal = sessionmaker(bind=engine)

def init_db():
    Base.metadata.create_all(engine)
