from src.utils.logger import logger
import random

class Enricher:
    def enrich_ip(self, ip_address):
        """Simulates GeoIP and ASN enrichment."""
        # In a real scenario, use geoip2 library with a database
        simulated_countries = ["US", "CN", "RU", "DE", "BR"]
        country = random.choice(simulated_countries)
        logger.info(f"Enriched {ip_address} -> Country: {country}")
        return {"country": country, "asn": "AS12345"}

    def enrich_url(self, url):
        return {"domain_age": "5 days"}
