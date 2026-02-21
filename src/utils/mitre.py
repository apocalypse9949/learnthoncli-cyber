class MitreMapper:
    # Static mapping for demonstration. In prod, this would load from STIX/TAXII.
    COMMON_MAPPINGS = {
        "botnet": ["T1584", "T1071"], # Compromised Infrastructure, Application Layer Protocol
        "ransomware": ["T1486", "T1490"], # Data Encrypted for Impact, Inhibit System Recovery
        "phishing": ["T1566", "T1078"], # Phishing, Valid Accounts
        "c2": ["T1071", "T1095"], # Application Layer Protocol, Non-Standard Port
        "scanner": ["T1595"], # Active Scanning
    }

    @staticmethod
    def get_techniques(tags):
        """Returns a list of MITRE Technique IDs based on IOC tags."""
        techniques = set()
        for tag in tags:
            tag_lower = tag.lower()
            for key, t_ids in MitreMapper.COMMON_MAPPINGS.items():
                if key in tag_lower:
                    techniques.update(t_ids)
        return list(techniques)

    @staticmethod
    def get_technique_name(t_id):
        NAMES = {
            "T1584": "Compromise Infrastructure",
            "T1071": "Application Layer Protocol",
            "T1486": "Data Encrypted for Impact",
            "T1566": "Phishing",
            "T1595": "Active Scanning",
            "T1190": "Exploit Public-Facing Application"
        }
        return NAMES.get(t_id, "Unknown Technique")
