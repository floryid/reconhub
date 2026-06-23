class WaybackPlugin:
    name = "wayback"

    async def run(self, context: dict) -> dict:
        return {"findings": []}


PLUGIN = WaybackPlugin()
