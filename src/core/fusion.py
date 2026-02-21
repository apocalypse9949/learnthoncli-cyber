import re
import json
from src.database.storage import Storage
from src.utils.logger import logger
from src.utils.mitre import MitreMapper
from src.utils.attribution import AttributionMapper

class FusionEngine:
    def __init__(self):
        self.storage = Storage()
        # Regex to extract IPs (ipv4)
        self.ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        
    def process_log(self, log_line):
        """Analyzes a log line for known IOCs."""
        # Extract potential IOCs
        ips = self.ip_pattern.findall(log_line)
        
        for ip in ips:
            # Check if this IP is in our Threat DB
            ioc = self.storage.get_ioc(ip)
            if ioc:
                self.trigger_alert(ioc, log_line)
                
    def trigger_alert(self, ioc, log_line):
        """Generates an alert."""
        risk_score = (ioc.confidence * 100)
        if ioc.severity == "critical":
            risk_score = 100
        elif ioc.severity == "high":
            risk_score *= 0.9
            
        # MITRE & Attribution
        tags = json.loads(ioc.tags) if ioc.tags else []
        mitre_ids = MitreMapper.get_techniques(tags)
        mitre_names = [MitreMapper.get_technique_name(tid) for tid in mitre_ids]
        actors = AttributionMapper.get_actors(tags)
        
        logger.critical(f"ALERT DETECTED! Found {ioc.type.upper()} {ioc.value} in logs!")
        logger.critical(f"   Source: {ioc.source} | Risk Score: {risk_score}")
        if mitre_ids:
            logger.critical(f"   MITRE TTPs: {', '.join(mitre_ids)} ({', '.join(mitre_names)})")
        if actors:
            logger.critical(f"   Attributed Actors: {', '.join(actors)}")
            
        logger.info(f"   Log Line: {log_line}")
        
        rule_name = f"Match {ioc.source}"
        if mitre_ids: rule_name += f" | TTPs: {','.join(mitre_ids)}"
        if actors: rule_name += f" | Actor: {','.join(actors)}"
        
        self.storage.create_alert(
            ioc_value=ioc.value,
            log_line=log_line,
            rule_name=rule_name,
            risk_score=risk_score
        )
