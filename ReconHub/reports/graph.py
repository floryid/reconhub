from __future__ import annotations

from pathlib import Path

import networkx as nx
import plotly.graph_objects as go

from ReconHub.core.models import ScanGraph


def export_interactive_graph(graph: ScanGraph, path: Path) -> None:
    network = nx.DiGraph()
    network.add_nodes_from(graph.nodes)
    network.add_edges_from(graph.edges)

    positions = nx.spring_layout(network, seed=42)
    edge_x: list[float] = []
    edge_y: list[float] = []
    for source, target in network.edges():
        x0, y0 = positions[source]
        x1, y1 = positions[target]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    node_x = [positions[node][0] for node in network.nodes()]
    node_y = [positions[node][1] for node in network.nodes()]
    labels = list(network.nodes())

    figure = go.Figure()
    figure.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            line={"width": 1, "color": "#718096"},
            hoverinfo="none",
            mode="lines",
        )
    )
    figure.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=labels,
            textposition="top center",
            marker={
                "size": 18,
                "color": "#00c2ff",
                "line": {"width": 1, "color": "#0f172a"},
            },
            hovertemplate="%{text}<extra></extra>",
        )
    )
    figure.update_layout(
        title="ReconHub Endpoint Relationship Graph",
        paper_bgcolor="#0f172a",
        plot_bgcolor="#0f172a",
        font={"color": "#e2e8f0"},
        margin={"l": 20, "r": 20, "t": 50, "b": 20},
        xaxis={"showgrid": False, "zeroline": False, "showticklabels": False},
        yaxis={"showgrid": False, "zeroline": False, "showticklabels": False},
    )
    figure.write_html(str(path), include_plotlyjs="cdn")
