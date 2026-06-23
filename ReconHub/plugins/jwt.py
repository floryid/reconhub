class JWTPlugin:
    name = "jwt"

    async def run(self, context: dict) -> dict:
        technologies = context.get("technologies")
        evidence = []
        if technologies is not None and "JWT" in getattr(technologies, "auth", []):
            evidence.append(context["target"])
        if not evidence:
            return {"findings": []}
        return {
            "findings": [
                {
                    "category": "auth",
                    "title": "JWT workflow detected, validate token handling manually",
                    "severity": "medium",
                    "evidence": ", ".join(evidence),
                    "confidence": 72,
                    "metadata": {"source": self.name},
                }
            ]
        }


PLUGIN = JWTPlugin()
