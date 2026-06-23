class JSPlugin:
    name = "js"

    async def run(self, context: dict) -> dict:
        findings = []
        for analysis in context.get("javascript", []):
            if analysis.graphql:
                findings.append(
                    {
                        "category": "graphql",
                        "title": "GraphQL endpoint discovered in JavaScript",
                        "severity": "medium",
                        "evidence": ", ".join(analysis.graphql),
                        "confidence": 78,
                        "metadata": {"source": self.name},
                    }
                )
        return {"findings": findings}


PLUGIN = JSPlugin()
