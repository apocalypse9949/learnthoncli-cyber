import logging
import random
import time
from src.database.storage import Storage, IOC

# Setup basic logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s', datefmt='[%H:%M:%S]')

def get_malicious_ip():
    """Retrieve a known malicious IP from the database to ensure the alert triggers."""
    storage = Storage()
    ioc = storage.db.query(IOC).filter_by(type='ip').first()
    if ioc:
        return ioc.value
    return "1.2.3.4" # Fallback

def trigger():
    log_file = "./access.log"
    ip = get_malicious_ip()
    
    # Simulate an SSH failure log
    log_line = f"Failed password for root from {ip} port {random.randint(1024, 65535)} ssh2"
    
    logging.info(f"Injecting Malicious Log into {log_file}...")
    logging.info(f"Log Line: {log_line}")
    
    with open(log_file, "a") as f:
        f.write(log_line + "\n")
        
    logging.info("Done! Check your 'monitor' terminal for the alert.")

if __name__ == "__main__":
    trigger()
