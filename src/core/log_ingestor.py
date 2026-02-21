import time
import os
from src.utils.logger import logger
from src.core.fusion import FusionEngine

class LogIngestor:
    def __init__(self, log_file_path):
        self.log_file_path = log_file_path
        self.fusion_engine = FusionEngine()
        self.running = False

    def tail_file(self):
        """Tails a log file and sends lines to Fusion Engine."""
        if not os.path.exists(self.log_file_path):
            logger.warning(f"Log file not found: {self.log_file_path}")
            logger.info(f"Creating empty log file: {self.log_file_path}")
            with open(self.log_file_path, 'w') as f:
                pass

        logger.info(f"Starting to tail log file: {self.log_file_path}")
        try:
            with open(self.log_file_path, "r") as f:
                # Go to the end of file
                f.seek(0, os.SEEK_END)
                
                self.running = True
                last_heartbeat = time.time()
                while self.running:
                    line = f.readline()
                    if not line:
                        if time.time() - last_heartbeat > 10:
                            logger.info("Monitoring... (No new logs)")
                            last_heartbeat = time.time()
                        time.sleep(0.5) # Sleep briefly
                        continue
                    
                    line = line.strip()
                    if line:
                        # Send to Fusion Engine
                        self.fusion_engine.process_log(line)
        except KeyboardInterrupt:
            logger.info("Stopping log tailing...")
        except Exception as e:
            logger.error(f"Error tailing file: {e}")

    def stop(self):
        self.running = False
