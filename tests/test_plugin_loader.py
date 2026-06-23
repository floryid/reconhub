from ReconHub.core.plugin_loader import PluginLoader


def test_plugin_loader_discovers_defaults() -> None:
    plugins = PluginLoader().load()
    names = {plugin.name for plugin in plugins}
    assert {"github", "wayback", "js", "graphql", "firebase", "jwt", "headers"}.issubset(names)
