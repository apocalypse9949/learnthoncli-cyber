class AttributionMapper:
    # Mapping tags/signatures to Threat Actors
    ACTOR_MAPPINGS = {
        "apt28": "APT28 (Fancy Bear)",
        "apt29": "APT29 (Cozy Bear)",
        "lazarus": "Lazarus Group",
        "fin7": "FIN7",
        "emotet": "Mummy Spider (Emotet)",
        "trickbot": "Wizard Spider (Trickbot)",
        "qakbot": "Black Basta (Qakbot)",
    }

    @staticmethod
    def get_actors(tags):
        """Returns a list of Threat Actors based on IOC tags."""
        actors = set()
        for tag in tags:
            tag_lower = tag.lower()
            if tag_lower in AttributionMapper.ACTOR_MAPPINGS:
                actors.add(AttributionMapper.ACTOR_MAPPINGS[tag_lower])
            # Heuristic: if tag starts with 'apt', assume it is an actor
            elif tag_lower.startswith("apt"):
                actors.add(tag.upper())
        return list(actors)
