"""
Browser Forensics Module
Extracts browsing artifacts (URL history, cookies, downloads) from
Chrome and Edge on Windows and correlates them against threat intelligence.
"""
import os
import sys
import shutil
import sqlite3
import json
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse
from src.database.storage import Storage
from src.utils.logger import logger
from src.utils.mitre import MitreMapper
from src.utils.attribution import AttributionMapper


# Chrome/Edge store timestamps as microseconds since 1601-01-01
CHROME_EPOCH = datetime(1601, 1, 1)


def chrome_time_to_datetime(chrome_timestamp):
    """Convert Chrome/Edge timestamp to Python datetime."""
    if not chrome_timestamp:
        return None
    try:
        return CHROME_EPOCH + timedelta(microseconds=chrome_timestamp)
    except (OverflowError, OSError):
        return None


def get_browser_paths():
    """Detect installed browsers and return paths to their profile data."""
    browsers = {}
    local_app = os.environ.get("LOCALAPPDATA", "")
    
    # Google Chrome
    chrome_path = os.path.join(local_app, "Google", "Chrome", "User Data", "Default")
    if os.path.exists(chrome_path):
        browsers["Chrome"] = chrome_path

    # Microsoft Edge
    edge_path = os.path.join(local_app, "Microsoft", "Edge", "User Data", "Default")
    if os.path.exists(edge_path):
        browsers["Edge"] = edge_path

    # Brave
    brave_path = os.path.join(local_app, "BraveSoftware", "Brave-Browser", "User Data", "Default")
    if os.path.exists(brave_path):
        browsers["Brave"] = brave_path

    return browsers


def safe_copy_db(db_path):
    """Copy a locked browser DB to a temp file for safe reading."""
    if not os.path.exists(db_path):
        return None
    try:
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
        tmp.close()
        shutil.copy2(db_path, tmp.name)
        return tmp.name
    except PermissionError:
        logger.warning(f"Permission denied: {db_path} (browser may be open, trying fallback)")
        # Fallback: try reading directly with WAL mode
        try:
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
            tmp.close()
            # Use raw file read as fallback
            with open(db_path, 'rb') as src:
                with open(tmp.name, 'wb') as dst:
                    dst.write(src.read())
            return tmp.name
        except Exception:
            logger.warning(f"Could not access {db_path} - skipping (close the browser to access)")
            return None
    except Exception as e:
        logger.warning(f"Could not copy {db_path}: {e}")
        return None


class BrowserIngestor:
    def __init__(self):
        self.storage = Storage()
        self.results = {
            "history": [],
            "cookies": [],
            "downloads": [],
            "threats_found": []
        }

    def extract_history(self, browser_name, profile_path):
        """Extract URL visit history from a browser profile."""
        history_db = os.path.join(profile_path, "History")
        tmp_db = safe_copy_db(history_db)
        if not tmp_db:
            logger.warning(f"[{browser_name}] History DB not found at {history_db}")
            return []

        entries = []
        try:
            conn = sqlite3.connect(tmp_db)
            cursor = conn.cursor()
            cursor.execute("""
                SELECT u.url, u.title, u.visit_count, u.last_visit_time, 
                       v.visit_time, v.transition
                FROM urls u
                LEFT JOIN visits v ON u.id = v.url
                ORDER BY v.visit_time DESC
                LIMIT 500
            """)
            for row in cursor.fetchall():
                url, title, visit_count, last_visit, visit_time, transition = row
                parsed = urlparse(url)
                entry = {
                    "browser": browser_name,
                    "url": url,
                    "domain": parsed.netloc,
                    "title": title or "",
                    "visit_count": visit_count,
                    "last_visit": str(chrome_time_to_datetime(last_visit)),
                    "visit_time": str(chrome_time_to_datetime(visit_time)),
                }
                entries.append(entry)
            conn.close()
        except Exception as e:
            logger.error(f"[{browser_name}] Error reading history: {e}")
        finally:
            os.unlink(tmp_db)

        logger.info(f"[{browser_name}] Extracted {len(entries)} history entries.")
        self.results["history"].extend(entries)
        return entries

    def extract_cookies(self, browser_name, profile_path):
        """Extract cookies from a browser profile."""
        cookie_db = os.path.join(profile_path, "Cookies")
        # Newer Chrome/Edge use "Network/Cookies"
        if not os.path.exists(cookie_db):
            cookie_db = os.path.join(profile_path, "Network", "Cookies")
        
        tmp_db = safe_copy_db(cookie_db)
        if not tmp_db:
            logger.warning(f"[{browser_name}] Cookie DB not found.")
            return []

        entries = []
        try:
            conn = sqlite3.connect(tmp_db)
            cursor = conn.cursor()
            cursor.execute("""
                SELECT host_key, name, path, expires_utc, is_secure, is_httponly,
                       last_access_utc, creation_utc
                FROM cookies
                ORDER BY last_access_utc DESC
                LIMIT 500
            """)
            for row in cursor.fetchall():
                host, name, path, expires, secure, httponly, last_access, created = row
                entry = {
                    "browser": browser_name,
                    "domain": host,
                    "cookie_name": name,
                    "path": path,
                    "secure": bool(secure),
                    "httponly": bool(httponly),
                    "last_access": str(chrome_time_to_datetime(last_access)),
                    "created": str(chrome_time_to_datetime(created)),
                }
                entries.append(entry)
            conn.close()
        except Exception as e:
            logger.error(f"[{browser_name}] Error reading cookies: {e}")
        finally:
            os.unlink(tmp_db)

        logger.info(f"[{browser_name}] Extracted {len(entries)} cookies.")
        self.results["cookies"].extend(entries)
        return entries

    def extract_downloads(self, browser_name, profile_path):
        """Extract download history from a browser profile."""
        history_db = os.path.join(profile_path, "History")
        tmp_db = safe_copy_db(history_db)
        if not tmp_db:
            return []

        entries = []
        try:
            conn = sqlite3.connect(tmp_db)
            cursor = conn.cursor()
            cursor.execute("""
                SELECT target_path, tab_url, total_bytes, start_time, end_time,
                       mime_type, original_mime_type
                FROM downloads
                ORDER BY start_time DESC
                LIMIT 200
            """)
            for row in cursor.fetchall():
                target, tab_url, size, start, end, mime, orig_mime = row
                parsed = urlparse(tab_url) if tab_url else None
                entry = {
                    "browser": browser_name,
                    "file_path": target,
                    "source_url": tab_url,
                    "domain": parsed.netloc if parsed else "",
                    "size_bytes": size,
                    "mime_type": mime,
                    "start_time": str(chrome_time_to_datetime(start)),
                    "end_time": str(chrome_time_to_datetime(end)),
                }
                entries.append(entry)
            conn.close()
        except Exception as e:
            logger.error(f"[{browser_name}] Error reading downloads: {e}")
        finally:
            os.unlink(tmp_db)

        logger.info(f"[{browser_name}] Extracted {len(entries)} downloads.")
        self.results["downloads"].extend(entries)
        return entries

    def correlate_with_threats(self):
        """Check all extracted URLs/domains against the threat intelligence DB."""
        threats = []

        # Check history URLs
        for entry in self.results["history"]:
            url = entry["url"]
            domain = entry["domain"]

            # Check full URL
            ioc = self.storage.get_ioc(url)
            if ioc:
                threat = self._build_threat(ioc, entry, "history")
                threats.append(threat)
                continue

            # Check domain
            ioc = self.storage.get_ioc(domain)
            if ioc:
                threat = self._build_threat(ioc, entry, "history")
                threats.append(threat)

        # Check cookie domains
        for entry in self.results["cookies"]:
            domain = entry["domain"].lstrip(".")
            ioc = self.storage.get_ioc(domain)
            if ioc:
                threat = self._build_threat(ioc, entry, "cookie")
                threats.append(threat)

        # Check download URLs
        for entry in self.results["downloads"]:
            url = entry.get("source_url", "")
            if url:
                ioc = self.storage.get_ioc(url)
                if ioc:
                    threat = self._build_threat(ioc, entry, "download")
                    threats.append(threat)

        self.results["threats_found"] = threats
        return threats

    def _build_threat(self, ioc, entry, artifact_type):
        """Build a threat report from an IOC match."""
        tags = json.loads(ioc.tags) if ioc.tags else []
        mitre_ids = MitreMapper.get_techniques(tags)
        mitre_names = [MitreMapper.get_technique_name(tid) for tid in mitre_ids]
        actors = AttributionMapper.get_actors(tags)

        risk_score = ioc.confidence * 100
        if ioc.severity == "critical":
            risk_score = 100
        elif ioc.severity == "high":
            risk_score *= 0.9

        threat = {
            "artifact_type": artifact_type,
            "matched_ioc": ioc.value,
            "ioc_type": ioc.type,
            "ioc_source": ioc.source,
            "severity": ioc.severity,
            "risk_score": risk_score,
            "mitre_ttps": mitre_ids,
            "mitre_names": mitre_names,
            "actors": actors,
            "browser": entry.get("browser", "Unknown"),
            "context": entry,
        }

        # Save to alerts DB
        rule_name = f"Browser {artifact_type} match | {ioc.source}"
        if mitre_ids:
            rule_name += f" | TTPs: {','.join(mitre_ids)}"
        if actors:
            rule_name += f" | Actor: {','.join(actors)}"

        self.storage.create_alert(
            ioc_value=ioc.value,
            log_line=json.dumps(entry, default=str),
            rule_name=rule_name,
            risk_score=risk_score
        )

        return threat

    def run(self, output_file=None):
        """Main entry point: scan all browsers and correlate."""
        browsers = get_browser_paths()

        if not browsers:
            logger.error("No supported browsers found on this system.")
            return self.results

        for name, path in browsers.items():
            logger.info(f"Scanning {name} at {path}...")
            self.extract_history(name, path)
            self.extract_cookies(name, path)
            self.extract_downloads(name, path)

        # Correlate
        threats = self.correlate_with_threats()

        # Summary
        logger.info(f"--- Browser Forensics Summary ---")
        logger.info(f"  History Entries : {len(self.results['history'])}")
        logger.info(f"  Cookies         : {len(self.results['cookies'])}")
        logger.info(f"  Downloads       : {len(self.results['downloads'])}")
        logger.info(f"  Threats Found   : {len(threats)}")

        if threats:
            for t in threats:
                logger.critical(f"THREAT: {t['matched_ioc']} ({t['severity']}) "
                                f"in {t['browser']} {t['artifact_type']}")
                if t['mitre_ttps']:
                    logger.critical(f"  TTPs: {', '.join(t['mitre_ttps'])}")
                if t['actors']:
                    logger.critical(f"  Actors: {', '.join(t['actors'])}")

        # Export to JSON
        if output_file:
            with open(output_file, "w") as f:
                json.dump(self.results, f, indent=2, default=str)
            logger.info(f"Full report exported to {output_file}")

        return self.results
