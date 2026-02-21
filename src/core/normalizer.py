class Normalizer:
    def normalize_log(self, log_line):
        """Standardizes a log line into a dict."""
        # TODO: Implement grok or regex parsing for different log formats
        return {"original": log_line}

    def normalize_ioc(self, raw_data, source):
        """Standardizes IOC data."""
        return {
            "value": raw_data.get("value"),
            "type": raw_data.get("type"),
            "source": source
        }
