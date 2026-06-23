class GraphQLPlugin:
    name = "graphql"

    async def run(self, context: dict) -> dict:
        evidence = sorted(
            {
                endpoint
                for analysis in context.get("javascript", [])
                for endpoint in analysis.graphql
            }
        )
        if "GraphQL" in getattr(context.get("technologies"), "auth", []) and not evidence:
            evidence = [context["target"]]
        if not evidence:
            return {"findings": []}
        return {
            "findings": [
                {
                    "category": "graphql",
                    "title": "GraphQL endpoint discovered, review auth and introspection",
                    "severity": "medium",
                    "evidence": ", ".join(evidence),
                    "confidence": 76,
                    "metadata": {"source": self.name},
                }
            ]
        }


PLUGIN = GraphQLPlugin()
