# QuantumGuard: reviewer and contributor guide

## What the project does

QuantumGuard is a local post-quantum risk knowledge-graph prototype. Its core work is
the ontology, source-backed data, graph construction, provenance, and validation.
It models a fictional organization's applications, devices, protocol configurations,
and cryptographic algorithms, follows their connections to identify vulnerable paths,
and applies explicit rules for priority and hardware-fit guidance.

It does **not** scan a real network or discover cryptography from running devices.
The inventory is a curated synthetic scenario.

## The three terms

### Ontology

An ontology is the schema and vocabulary: it defines the kinds of things and the
allowed meaning of links between them. In [ontology.ttl](../kg/ontology.ttl):

- Classes include `Application`, `Device`, `Protocol`, `Algorithm`, and `QuantumThreat`.
- Relations include `runsOn`, `usesProtocol`, `implementsAlgorithm`, and `vulnerableTo`.
- Each relation has a domain and range. For example, `runsOn` connects an Application
  to a Device, not an Algorithm to a Protocol.

The project vendors the STAC Algorithms Ontology in [kg/vendor/stac.n3](../kg/vendor/stac.n3)
and loads that vocabulary into the RDFLib graph. QuantumGuard's algorithm classes are
connected to the relevant existing STAC classes using `rdfs:subClassOf` and
`skos:closeMatch`. This **does use the existing STAC vocabulary**, but extends it:
STAC supplies generic algorithm taxonomy; QuantumGuard adds applications, devices,
protocol configurations, quantum threats, benchmark-informed rules, and migration paths.
It is not a wholesale replacement for STAC and does not declare `owl:imports`.
`primitive`, `parameter_set`, and
`nist_quantum_level` are CBOM-style attributes. The project does not import the full
CBOM ontology; describe this as reuse/alignment, not a complete CBOM implementation.

### Knowledge graph (KG)

A KG is the actual connected facts represented using the ontology. Each fact is an
RDF triple:

```text
app_smartmeter --runsOn--> dev_esp32s3_01
dev_esp32s3_01 --usesProtocol--> proto_tls13_ecdhe_ecdsa
proto_tls13_ecdhe_ecdsa --implementsAlgorithm--> algo_ecdh_p256
algo_ecdh_p256 --vulnerableTo--> threat_shor
```

The application is indirectly vulnerable because the graph has a path from that
application to a vulnerable algorithm and threat. The SPARQL query in
[queries.py](../kg/queries.py) traverses that path; the app/device/protocol edges
come from the CSV inventory and algorithm status.

### Data

The persistent source of truth is the six CSV files in `data/processed/`. They remain
ordinary files in the repository. `kg/loader.py` reads them and builds an RDFLib graph
in process memory when a graph query runs. The graph is rebuilt from CSV; this version
does not persist it, use Neo4j, or send inventory data to a service.

`edges.csv` contains manually curated inventory relationships. The loader derives
additional facts such as:

- `runsOn` from `applications.runs_on_device`
- `vulnerableTo` from `algorithms.quantum_status`
- `replacedBy` from `algorithms.replaced_by`
- `standardizedIn` from `algorithms.standard`

Hardware benchmark records stay in `benchmarks.csv` and are read by the hardware-fit
query. They are **not currently represented as benchmark nodes in the RDF graph**.
Do not claim they are stored there.

## Where each kind of data came from

See [data/SOURCES.md](../data/SOURCES.md) for the full source register and caveats.

- Algorithm names, standards, and security metadata are based on NIST FIPS 203, 204,
  and 205 references.
- Performance and stack-memory figures are derived from pqm4 benchmark tables.
- pqm4 numbers use Cortex-M4. On an ESP32-S3 (Xtensa-LX7), they are proxy evidence,
  not measurements on that hardware.
- Several device/app names, assignments, sensitivities, shelf lives, and protocol
  edges are synthetic. They represent a fictional inventory and are disclosed as such.
- Missing benchmark data must remain unknown; it must not be estimated or presented
  as measured.

## What the current app actually runs

The Streamlit app is a local KG explorer with a deterministic question router. It
selects one of the Python KG query functions and formats the result. It is **not
currently calling Gemini or another language model**. `agent/mock_kg.py` is retained
for early mock development, but the live app imports query functions from
`kg/queries.py`.

The "no-KG" toggle is an honest placeholder response, not an independent LLM
baseline. Consequently, the current result CSV is not a valid experiment proving an
LLM-with-KG improvement. A fair comparison would require the same configured model
and prompt in both modes, with tools enabled only in KG mode.

## Accuracy and intake validation

There is no defensible factual-accuracy percentage yet. The validator measures
structural consistency; source-by-source correctness needs human verification.
Read [data/QUALITY.md](../data/QUALITY.md) for what is checked, evidence levels, and
the exact workflow to stage and validate new source data before promoting it.

## Reading the answer

- **Answer**: readable summary from a local query and/or rule.
- **Graph path**: connected IDs supporting an indirect graph finding. For example,
  `app_smartmeter -> device -> protocol -> ECDH -> Shor`.
- **Evidence**: the CSV/benchmark source or rule used.
- **Confidence**: a qualitative label. `medium` flags proxy hardware evidence; it is
  not a calibrated probability.
- **See the exact query result** in the Streamlit expander to inspect returned JSON.

An algorithm question should return that algorithm's status. An application question
should return its application-to-threat paths. If the answer does not match the
question, treat it as a bug; do not present a mismatched answer as ontology reasoning.

## How to present to reviewers

1. Open **Knowledge graph** and show source data, graph paths, and triple count.
2. Open **Ontology & data pipeline** and distinguish the vocabulary from instance facts.
3. Ask: "Is the Smart Meter Telemetry application vulnerable? Show its path."
4. Explain each path hop and point out that `runsOn`/`vulnerableTo` are derived while
   protocol assignments are curated in `edges.csv`.
5. Ask a hardware-fit question and state clearly that ESP32-S3 results use Cortex-M4
   proxy data.
6. Disclose the synthetic inventory, lack of measured factual-accuracy percentage, and
   lack of live LLM/no-KG baseline.

## Run locally

From the repository root:

```powershell
python -m pip install -r requirements.txt
python -m streamlit run app/streamlit_app.py
```

No API key or Neo4j server is needed for this local KG prototype.
