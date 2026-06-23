class HeadersPlugin:
    name = "headers"

    async def run(self, context: dict) -> dict:
        technologies = context.get("technologies")
        if technologies is None:
            return {"findings": []}
        missing = [
            header
            for header, present in getattr(technologies, "security_headers", {}).items()
            if not present
        ]
        if not missing:
            return {"findings": []}
        return {
            "findings": [
                {
                    "category": "headers",
                    "title": "Missing security headers detected",
                    "severity": "low",
                    "evidence": ", ".join(missing),
                    "confidence": 68,
                    "metadata": {"source": self.name},
                }
            ]
        }


PLUGIN = HeadersPlugin()
