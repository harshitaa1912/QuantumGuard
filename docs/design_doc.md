# QuantumGuard Design Document

## 1. Purpose and scope

QuantumGuard is a local, ontology-driven post-quantum cryptography (PQC) risk
knowledge-graph prototype. Its primary deliverable is a traceable graph built from
source data and explicit scenario inputs. Queries and the Streamlit interface are
ways to inspect the graph; this is not a network scanner and not an LLM chatbot.

The application, device, and protocol inventory is a fictional organization. The
project does not discover cryptography from deployed systems or claim that this
inventory represents a real customer environment.

## 2. Ontology and STAC reuse

The ontology in [`kg/ontology.ttl`](../kg/ontology.ttl) distinguishes the project
concepts `Application`, `Device`, `Protocol`, `Algorithm`, `QuantumThreat`,
`Standard`, and `Library`. Object properties describe allowed relationships, with
domains and ranges—for example, `runsOn` connects an `Application` to a `Device`.

The project vendors the STAC Algorithms Ontology at
[`kg/vendor/stac.n3`](../kg/vendor/stac.n3). Its vocabulary is loaded alongside the
QuantumGuard ontology. QuantumGuard algorithm classes are subclasses of relevant
STAC algorithm classes, so STAC provides an existing generic algorithm taxonomy.
QuantumGuard extends that vocabulary with deployment context, quantum threats,
standards, and migration relationships. This is an alignment/extension, not a
wholesale adoption of STAC and not an `owl:imports` declaration. CBOM-style fields
such as `primitive`, `parameter_set`, and `nist_quantum_level` are vocabulary
alignment, not a full CBOM implementation.

## 3. Source data, provenance, and storage

The six CSV files in `data/processed/` are the persistent source of truth for the
contract dataset. The source documents and research inputs are under `data/raw/`;
dataset-level attribution is recorded in `data/provenance.csv` and described in
[`data/SOURCES.md`](../data/SOURCES.md). Curated deployment edges have row-level
`source_doc` values in `edges.csv`; benchmark rows include their own source.

At query time, `kg/loader.py` validates the CSV snapshot, parses the local STAC
vocabulary and QuantumGuard Turtle ontology, and constructs an RDFLib graph in
process memory. The graph is rebuilt from the CSVs and is not persisted to Neo4j or
another database. The source CSVs and downloaded documents remain ordinary local
files; this workflow does not send inventory data to a service.

The loader creates RDF statement annotations for graph relations, including the
citation and, for URL citations, `prov:wasDerivedFrom`. Benchmark records remain in
`benchmarks.csv` and are read by the hardware-fit query; they are not modeled as
benchmark nodes in the current graph.

The loaded graph includes both source/curated facts and derived facts:

- `runsOn` is derived from `applications.csv:runs_on_device`.
- `vulnerableTo` is derived from `algorithms.csv:quantum_status`.
- `replacedBy` is derived from `algorithms.csv:replaced_by`.
- `standardizedIn` is derived from `algorithms.csv:standard`.
- Protocol and algorithm deployment relationships come from curated `edges.csv`.

Each derived relation records its input field or rule as a citation. This provides
traceability, but it does not prove that an upstream source supports the original
CSV value.

## 4. Intake validation and graph construction

New data should be staged as a complete snapshot before replacing
`data/processed/`. The pipeline applies two validation layers:

1. `data/validate_csv.py` checks the contract headers, identifiers, uniqueness,
   allowed values, numeric constraints, references, required source citations,
   canonical algorithm coverage, and quantum-status/security-level consistency.
2. `kg/validate_graph.py` loads the validated CSVs and ontology, checks relation
   domain/range compatibility, and verifies that loaded relations have provenance
   annotations.

The graph loader repeats CSV validation on each build and raises an error rather
than loading an invalid snapshot. These checks are structural and logical. They do
not fetch citations, independently verify source content, or automatically approve
new claims. A person must review the source and the expected graph/query changes
before a staged snapshot is promoted. The step-by-step workflow is in
[`data/QUALITY.md`](../data/QUALITY.md).

## 5. Risk rules and evidence limits

The rules in `kg/rules.py` calculate deterministic guidance from configured
assumptions such as RAM headroom, migration duration, CRQC horizon, and priority
thresholds. These are project assumptions, not empirically measured constants.

The 24 benchmark rows derive from pqm4 Cortex-M4 measurements. They are
Cortex-M4 evidence; applying them to ESP32-S3 is a proxy, not an ESP32-S3
measurement. Some synthetic inventory assignments and attributes are fictional.
Missing measurements remain unknown rather than being estimated.

There is no defensible factual-accuracy percentage at present. The existing
evaluation is a small regression/substring diagnostic, not semantic grading, and
there is no independent language-model baseline. CSV and graph consistency checks
must not be described as proof of factual accuracy or improved model performance.
See [`data/QUALITY.md`](../data/QUALITY.md) for evidence categories and the
reviewer-ready accuracy statement.

## 6. Query and user interface

`kg/queries.py` exposes deterministic graph queries for application risk paths,
algorithm status, migration candidates, and hardware fit. The Streamlit application
rebuilds/queries the local KG and displays graph paths and supporting evidence. The
question router formats these query results; it currently does not call Gemini or
another language model. The KG-off option is not a valid independent LLM baseline.

## 7. Running and validating

From the repository root:

```powershell
python -m pip install -r requirements.txt
python -m streamlit run app/streamlit_app.py
```

Validate both the complete dataset and the stub, then run graph validation and
tests:

```powershell
python data/validate_csv.py data/processed
python data/validate_csv.py data/stub
python kg/validate_graph.py data/processed
python -m pytest -q
python eval/run_eval.py
```

## 8. Reviewer walkthrough

1. Show `data/raw/` and `data/SOURCES.md` to identify primary documents, benchmark
   sources, local storage, and the synthetic inventory.
2. Show `data/provenance.csv` and explain dataset-level attribution versus
   row-specific edge and benchmark citations.
3. Show the STAC vocabulary and `kg/ontology.ttl`; distinguish ontology classes
   and relation constraints from instance facts in the CSV-built graph.
4. Run graph validation, then inspect an application-to-algorithm-to-threat path and
   identify which edges are curated and which are derived.
5. Explain the validation gate, in-memory graph lifecycle, benchmark proxy caveat,
   synthetic inputs, and the absence of a measured factual-accuracy score.
