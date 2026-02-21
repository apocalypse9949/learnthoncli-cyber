import requests
import csv
import io
from src.config import settings
from src.database.storage import Storage
from src.utils.logger import logger

class ThreatIngestor:
    def __init__(self):
        self.storage = Storage()
        
    def fetch_urlhaus(self):
        """Fetches recent malicious URLs from URLHaus CSV."""
        try:
            logger.info("Fetching URLHaus (CSV)...")
            # Stream the response to handle large files
            with requests.get(settings.URLHAUS_API, stream=True) as response:
                if response.status_code == 200:
                    f = io.StringIO(response.content.decode('utf-8', errors='ignore'))
                    reader = csv.reader(filter(lambda x: not x.startswith('#'), f))
                    
                    batch = []
                    count = 0
                    for row in reader:
                        if not row: continue
                        if len(row) > 2:
                            url = row[2]
                            tags = row[6].split(',') if len(row) > 6 else []
                            threat = row[5] if len(row) > 5 else "malware"
                            
                            if url:
                                batch.append({
                                    "value": url,
                                    "type": "url",
                                    "source": "urlhaus",
                                    "severity": "high",
                                    "confidence": 0.8,
                                    "tags": tags + [threat]
                                })
                        
                        # Process in batches of 500
                        if len(batch) >= 500:
                            self.storage.bulk_add_iocs(batch)
                            count += len(batch)
                            print(f"Ingested {count} IOCs...", end='\r')
                            batch = []
                            
                    # Process remaining
                    if batch:
                        self.storage.bulk_add_iocs(batch)
                        count += len(batch)
                        
                    logger.info(f"\nIngested {count} IOCs from URLHaus.")
                else:
                    logger.error(f"Failed to fetch URLHaus: {response.status_code}")
        except Exception as e:
            logger.error(f"Error fetching URLHaus: {e}")

    def fetch_feodo(self):
        """Fetches Feodo Tracker botnet IPs (CSV)."""
        try:
            logger.info("Fetching Feodo Tracker (CSV)...")
            response = requests.get(settings.FEODO_TRACKER_API)
            if response.status_code == 200:
                content = response.content.decode('utf-8', errors='ignore')
                f = io.StringIO(content)
                reader = csv.reader(filter(lambda x: not x.startswith('#'), f))
                
                batch = []
                count = 0
                for row in reader:
                    if not row: continue
                    # CSV Format based on debug output: 
                    # First_Seen, Dst_IP, Dst_Port, C2_Status, ...
                    # Index: 0, 1, 2, 3
                    if len(row) > 3:
                        ip = row[1]
                        status = row[3]
                        # Optional malware column
                        malware = row[5] if len(row) > 5 else "botnet"
                        
                        if ip and status == 'online':
                            batch.append({
                                "value": ip,
                                "type": "ip",
                                "source": "feodo",
                                "severity": "critical",
                                "confidence": 0.9,
                                "tags": [malware, "botnet", "c2"]
                            })
                        # Process in batches
                        if len(batch) >= 500:
                            self.storage.bulk_add_iocs(batch)
                            count += len(batch)
                            print(f"Ingested {count} IOCs from Feodo...", end='\r')
                            batch = []
                            
                # Process remaining
                if batch:
                    self.storage.bulk_add_iocs(batch)
                    count += len(batch)
                    
                logger.info(f"\nIngested {count} IOCs from Feodo Tracker.")
            else:
                logger.error(f"Failed to fetch Feodo: {response.status_code}")
        except Exception as e:
            logger.error(f"Error fetching Feodo Tracker: {e}")

    def run(self):
        self.fetch_urlhaus()
        self.fetch_feodo()
