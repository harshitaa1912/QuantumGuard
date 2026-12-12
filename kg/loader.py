from pathlib import Path
from hashlib import sha256
import pandas as pd
from rdflib import Graph, Literal, Namespace, RDF, RDFS, URIRef

from data.validate_csv import validate_csv_directory

QG = Namespace("http://quantumguard.example/onto#")
OFFSET = {"vulnerable": QG.threat_shor, "reduced": QG.threat_grover}
ROOT = Path(__file__).resolve().parents[1]
PROV = Namespace("http://www.w3.org/ns/prov#")

def _read(directory: Path, name: str) -> pd.DataFrame:
    path = directory / name
    return pd.read_csv(path) if path.exists() else pd.DataFrame()

def _node(value: str) -> URIRef:
    return QG[str(value)]

def _types(graph: Graph, node: URIRef) -> set[URIRef]:
    types = set(graph.objects(node, RDF.type))
    for type_node in tuple(types):
        types.update(graph.transitive_objects(type_node, RDFS.subClassOf))
    return types

def _record_provenance(
    graph: Graph,
    source: URIRef,
    relation: URIRef,
    target: URIRef,
    citation: str,
) -> None:
    key = "|".join((str(source), str(relation), str(target), citation))
    statement = URIRef(f"{QG}statement_{sha256(key.encode('utf-8')).hexdigest()}")
    graph.add((statement, RDF.type, RDF.Statement))
    graph.add((statement, RDF.subject, source))
    graph.add((statement, RDF.predicate, relation))
    graph.add((statement, RDF.object, target))
    graph.add((statement, QG.sourceCitation, Literal(citation)))
    if citation.startswith(("https://", "http://")):
        graph.add((statement, PROV.wasDerivedFrom, URIRef(citation)))

def _edge(
    graph: Graph,
    source: URIRef,
    relation: URIRef,
    target: URIRef,
    citation: str,
) -> None:
    source_types = _types(graph, source)
    target_types = _types(graph, target)
    for domain in graph.objects(relation, RDFS.domain):
        allowed = set(graph.transitive_objects(domain, RDFS.subClassOf)) | {domain}
        if not source_types & allowed:
            raise ValueError(f"Domain violation: {source} {relation} {target}")
    for range_type in graph.objects(relation, RDFS.range):
        allowed = set(graph.transitive_objects(range_type, RDFS.subClassOf)) | {range_type}
        if not target_types & allowed:
            raise ValueError(f"Range violation: {source} {relation} {target}")
    graph.add((source, relation, target))
    _record_provenance(graph, source, relation, target, citation)

def load_graph(
    data_dir: str | Path | None = None,
    require_canonical: bool = True,
) -> Graph:
    directory = Path(data_dir) if data_dir is not None else ROOT / "data" / "processed"
    errors = validate_csv_directory(directory, require_canonical=require_canonical)
    if errors:
        raise ValueError("CSV validation failed:\n- " + "\n- ".join(errors))

    graph = Graph()
    graph.parse(str(ROOT / "kg" / "ontology.ttl"), format="turtle")
    vendor = ROOT / "kg" / "vendor" / "stac.n3"
    if vendor.exists():
        graph.parse(str(vendor), format="n3")

    for threat in ("threat_shor", "threat_grover"):
        graph.add((_node(threat), RDF.type, QG.QuantumThreat))

    for row in _read(directory, "devices.csv").itertuples():
        node = _node(row.device_id)
        graph.add((node, RDF.type, QG.Device))
        graph.add((node, QG.ramKb, Literal(int(row.ram_kb))))
        graph.add((node, QG.flashKb, Literal(int(row.flash_kb))))
        graph.add((node, QG.cpuClass, Literal(row.cpu_class)))
        graph.add((node, QG.sourceCitation, Literal("Device inventory; see data/provenance.csv")))
    for row in _read(directory, "applications.csv").itertuples():
        node = _node(row.app_id)
        graph.add((node, RDF.type, QG.Application))
        graph.add((node, QG.dataSensitivity, Literal(int(row.data_sensitivity))))
        graph.add((node, QG.dataShelfLifeYears, Literal(int(row.data_shelf_life_years))))
        graph.add((node, QG.internetFacing, Literal(row.internet_facing == "yes")))
        graph.add((node, QG.sourceCitation, Literal("Synthetic application inventory")))
    for row in _read(directory, "protocols.csv").itertuples():
        node = _node(row.protocol_id)
        graph.add((node, RDF.type, QG.Protocol))
        graph.add((node, QG.name, Literal(row.name)))
        graph.add((node, QG.version, Literal(row.version)))
        graph.add((node, QG.sourceCitation, Literal("Synthetic protocol inventory")))

    algorithms = _read(directory, "algorithms.csv")
    for row in algorithms.itertuples():
        node = _node(row.algo_id)
        graph.add((node, RDF.type, QG[str(row.parent_class)]))
        graph.add((node, QG.quantumStatus, Literal(row.quantum_status)))
        graph.add((node, QG.primitive, Literal(row.primitive)))
        graph.add((node, QG.nistQuantumSecurityLevel, Literal(int(row.nist_quantum_level))))
        parameter_set = getattr(row, "parameter_set", None)
        if parameter_set is not None and pd.notna(parameter_set) and str(parameter_set).strip():
            graph.add((node, QG.parameterSet, Literal(str(row.parameter_set))))
        citation = (
            f"https://csrc.nist.gov/pubs/fips/{str(row.standard)[-3:]}/final"
            if pd.notna(row.standard) and str(row.standard).strip()
            else "NIST IR 8547 / canonical algorithm mapping; see data/provenance.csv"
        )
        graph.add((node, QG.sourceCitation, Literal(citation)))
        if (row.quantum_status == "vulnerable") != (int(row.nist_quantum_level) == 0):
            raise ValueError(f"R1b: {row.algo_id}")

    for row in _read(directory, "applications.csv").itertuples():
        _edge(
            graph,
            _node(row.app_id),
            QG.runsOn,
            _node(row.runs_on_device),
            "Derived from applications.csv:runs_on_device (synthetic inventory)",
        )
    for row in algorithms.itertuples():
        node = _node(row.algo_id)
        if row.quantum_status in OFFSET:
            _edge(
                graph, node, QG.vulnerableTo, OFFSET[row.quantum_status],
                "Derived from algorithms.csv:quantum_status; see data/provenance.csv",
            )
        if pd.notna(row.replaced_by) and str(row.replaced_by).strip():
            _edge(
                graph, node, QG.replacedBy, _node(str(row.replaced_by)),
                "Derived from algorithms.csv:replaced_by; see data/provenance.csv",
            )
        if pd.notna(row.standard) and str(row.standard).strip():
            standard = _node(str(row.standard))
            graph.add((standard, RDF.type, QG.Standard))
            _edge(
                graph, node, QG.standardizedIn, standard,
                "Derived from algorithms.csv:standard; see data/provenance.csv",
            )

    allowed = {"usesProtocol", "implementsAlgorithm", "supportedBy", "requiresRam"}
    for row in _read(directory, "edges.csv").itertuples():
        if row.relation not in allowed:
            raise ValueError(f"Invalid relation: {row.relation}")
        source = _node(row.source_id)
        target = _node(row.target_id)
        if str(row.relation) == "supportedBy":
            graph.add((target, RDF.type, QG.Library))
        if str(row.relation) == "requiresRam":
            graph.add((target, RDF.type, QG.Device))
        _edge(
            graph, source, QG[str(row.relation)], target, str(row.source_doc)
        )
    return graph
