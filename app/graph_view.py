from pathlib import Path
import pandas as pd

def build_graph_html(output_path: str = "docs/graph.html") -> str:
    edges = pd.read_csv("data/processed/edges.csv")
    nodes = set(edges["source_id"]) | set(edges["target_id"])
    dot = ["digraph QuantumGuard {", '  rankdir=LR;', '  node [shape=box, style=rounded];']
    for node in sorted(nodes):
        dot.append(f'  "{node}" [label="{node}"];')
    for row in edges.itertuples():
        dot.append(f'  "{row.source_id}" -> "{row.target_id}" [label="{row.relation}"];')
    dot.append("}")
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(dot), encoding="utf-8")
    return str(path)
