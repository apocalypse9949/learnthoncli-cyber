from sqlalchemy.orm import Session
from sqlalchemy import func
from src.database.models import IOC, Alert, SessionLocal
from datetime import datetime
import json

class Storage:
    def __init__(self):
        self.db = SessionLocal()

    def bulk_add_iocs(self, ioc_list):
        """
        Bulk adds or updates IOCs.
        ioc_list: list of dicts with keys: value, type, source, severity, confidence, tags
        """
        # For SQLite, it's faster to verify existence in chunks or simply insert ignoring errors if we didn't care about updates.
        # But we want to update last_seen/tags.
        # Optimized approach: Load existing IOCs in memory (or chunk) for the batch
        
        # simplified bulk commit
        for ioc_data in ioc_list:
            self.add_ioc(
                value=ioc_data['value'],
                ioc_type=ioc_data['type'],
                source=ioc_data['source'],
                severity=ioc_data['severity'],
                confidence=ioc_data['confidence'],
                tags=ioc_data['tags'],
                commit=False # New flag to defer commit
            )
        self.db.commit()

    def add_ioc(self, value, ioc_type, source, severity="medium", confidence=0.5, tags=[], commit=True):
        existing = self.db.query(IOC).filter_by(value=value).first()
        if existing:
            existing.last_seen = datetime.utcnow()
            existing.confidence = max(existing.confidence, confidence)
            
            # Merge tags logic - Deduplication of tags
            existing_tags = json.loads(existing.tags) if existing.tags else []
            new_tags = set(existing_tags)
            new_tags.update(tags)
            existing.tags = json.dumps(list(new_tags))
            
            if commit: self.db.commit()
            return existing
        
        new_ioc = IOC(
            value=value,
            type=ioc_type,
            source=source,
            severity=severity,
            confidence=confidence,
            tags=json.dumps(tags)
        )
        self.db.add(new_ioc)
        if commit: self.db.commit()
        return new_ioc

    def get_ioc(self, value):
        return self.db.query(IOC).filter_by(value=value).first()

    def create_alert(self, ioc_value, log_line, rule_name, risk_score):
        alert = Alert(
            ioc_value=ioc_value,
            source_log=log_line,
            rule_name=rule_name,
            risk_score=risk_score
        )
        self.db.add(alert)
        self.db.commit()
        return alert

    def close(self):
        self.db.close()

    # ── Dashboard Queries ──────────────────────────────────────────────

    def get_ioc_count(self):
        return self.db.query(func.count(IOC.id)).scalar() or 0

    def get_alert_count(self):
        return self.db.query(func.count(Alert.id)).scalar() or 0

    def get_ioc_stats(self):
        total = self.get_ioc_count()
        by_type = dict(
            self.db.query(IOC.type, func.count(IOC.id))
            .group_by(IOC.type).all()
        )
        by_severity = dict(
            self.db.query(IOC.severity, func.count(IOC.id))
            .group_by(IOC.severity).all()
        )
        by_source = dict(
            self.db.query(IOC.source, func.count(IOC.id))
            .group_by(IOC.source).all()
        )
        return {
            "total": total,
            "by_type": by_type,
            "by_severity": by_severity,
            "by_source": by_source,
        }

    def get_recent_alerts(self, limit=20):
        return (
            self.db.query(Alert)
            .order_by(Alert.timestamp.desc())
            .limit(limit)
            .all()
        )

    def get_all_iocs(self, limit=50):
        return (
            self.db.query(IOC)
            .order_by(IOC.last_seen.desc())
            .limit(limit)
            .all()
        )
