import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

class Config:
    DATABASE_URL = f"sqlite:///{DATA_DIR}/tis.db"
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    
    # Threat Feeds
    URLHAUS_API = "https://urlhaus.abuse.ch/downloads/csv_recent/"
    FEODO_TRACKER_API = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv" # Full list, likely more data
    TOR_EXIT_NODES_API = "https://check.torproject.org/torbulkexitlist"

    # SIEM Settings
    SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", 514))
    
settings = Config()
