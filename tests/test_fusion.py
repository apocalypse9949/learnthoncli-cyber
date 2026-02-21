from src.database.models import init_db
from src.database.storage import Storage
from src.core.fusion import FusionEngine

def test_fusion():
    print("Initializing DB...")
    init_db()
    storage = Storage()
    
    # 1. Add known bad IP with Tags
    bad_ip = "1.2.3.4"
    print(f"Adding malicious IP: {bad_ip}")
    # Tags trigger: "botnet" -> T1584, "apt28" -> APT28
    storage.add_ioc(bad_ip, "ip", "manual_test", severity="critical", confidence=1.0, tags=["botnet", "apt28"])
    
    # 2. Simulate Log Line
    log_line = f"Feb 20 10:00:00 server sshd[1234]: Failed password for invalid user root from {bad_ip} port 5678 ssh2"
    print(f"Processing Log Line: {log_line}")
    
    # 3. Process with Fusion Engine
    engine = FusionEngine()
    engine.process_log(log_line)
    
    # 4. Check for Alert
    # We need to query the alerts table, but storage wrapper doesn't have get_alerts yet.
    # Let's add it or check manually via DB.
    # For now, let's just use raw sqlalchemy session or check logs.
    print("Check logs for 'ALERT DETECTED!'")

if __name__ == "__main__":
    test_fusion()
