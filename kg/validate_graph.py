"""Validate CSV input, load the graph, and verify relation provenance annotations."""

import argparse
import sys
from pathlib import Path

from rdflib import RDF

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kg.loader import QG, load_graph


RELATIONS = {
    QG.runsOn,
    QG.usesProtocol,
    QG.implementsAlgorithm,
    QG.vulnerableTo,
    QG.replacedBy,
    QG.standardizedIn,
    QG.supportedBy,
    QG.requiresRam,
}


def validate_graph(directory: str | Path) -> tuple[int, int, list[str]]:
    graph = load_graph(directory)
    statements = {}
    for statement in graph.subjects(RDF.type, RDF.Statement):
        source = graph.value(statement, RDF.subject)
        relation = graph.value(statement, RDF.predicate)
        target = graph.value(statement, RDF.object)
        citation = graph.value(statement, QG.sourceCitation)
        if source is not None and relation is not None and target is not None:
            statements[(source, relation, target)] = citation

    relation_triples = [
        (source, relation, target)
        for source, relation, target in graph
        if relation in RELATIONS
    ]
    missing = [
        f"{source} {relation} {target}"
        for source, relation, target in relation_triples
        if not statements.get((source, relation, target))
    ]
    return len(graph), len(relation_triples), missing


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default="data/processed")
    args = parser.parse_args()
    try:
        triples, relations, missing = validate_graph(args.directory)
    except (OSError, ValueError) as exc:
        print(f"GRAPH VALIDATION FAILED: {exc}")
        return 1
    if missing:
        print(f"GRAPH VALIDATION FAILED: {len(missing)} relation(s) lack provenance")
        for triple in missing:
            print(f"  - {triple}")
        return 1
    print("CSV validation: PASS")
    print("Ontology domain/range validation: PASS (checked during graph load)")
    print(f"RDF graph: PASS ({triples} triples; {relations} typed relations with provenance)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
