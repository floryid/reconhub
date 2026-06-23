class FirebasePlugin:
    name = "firebase"

    async def run(self, context: dict) -> dict:
        findings = []
        for analysis in context.get("javascript", []):
            for secret in analysis.potential_secrets:
                if secret.startswith("AIza"):
                    findings.append(
                        {
                            "category": "firebase",
                            "title": "Firebase key pattern found",
                            "severity": "high",
                            "evidence": secret,
                            "confidence": 88,
                            "metadata": {"source": self.name},
                        }
                    )
        return {"findings": findings}


PLUGIN = FirebasePlugin()
