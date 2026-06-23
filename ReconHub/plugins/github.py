class GitHubPlugin:
    name = "github"

    async def run(self, context: dict) -> dict:
        return {"findings": []}


PLUGIN = GitHubPlugin()
