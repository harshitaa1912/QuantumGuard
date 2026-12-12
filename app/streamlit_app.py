"""Knowledge graph and data provenance explorer for QuantumGuard."""

from pathlib import Path

import pandas as pd
import streamlit as st

from agent.agent import run_agent
from kg.loader import load_graph
from kg.queries import get_vulnerable_assets, prioritize_assets

ROOT = Path(__file__).resolve().parents[1]

st.set_page_config(page_title="QuantumGuard KG", page_icon="🔐", layout="wide")
st.title("QuantumGuard")
st.caption("Ontology-backed post-quantum risk and data provenance explorer")

with st.sidebar:
    st.header("Project scope")
    st.write(
        "It loads project CSVs into an RDF graph and runs deterministic queries/rules. "
        "The graph and data pipeline are the main project; the query panel is only an interface."
    )
    st.info("CSV files are persistent source data. The RDF graph is rebuilt in memory when queried; no Neo4j server is used.")

tab_data, tab_explain, tab_ask = st.tabs(
    ["Knowledge graph", "Ontology & data pipeline", "Query findings"]
)

with tab_ask:
    st.subheader("Inspect one finding")
    st.write("Use this secondary panel to retrieve a finding from the validated local graph and source data.")
    examples = [
        "Is ECDH P-256 quantum-vulnerable?",
        "Is the Smart Meter Telemetry application vulnerable? Show its path.",
        "Does ML-DSA-65 fit the ESP32-S3?",
        "Recommend a migration for ECDH on the ESP32-S3.",
        "Which application has the highest priority?",
        "What is the priority score formula?",
    ]
    selected = st.selectbox("Example question", ["Choose an example..."] + examples)
    with st.form("question_form"):
        typed_question = st.text_input("Your question", placeholder="e.g. Is RSA-2048 vulnerable?")
        use_kg = st.toggle("Query the knowledge graph", value=True)
        submitted = st.form_submit_button("Get answer")

    if submitted:
        question = typed_question.strip() or (selected if selected != "Choose an example..." else "")
        if not question:
            st.warning("Choose an example or enter a question.")
        else:
            result = run_agent(question, use_kg=use_kg)
            st.markdown("### Result")
            st.markdown(result["answer"].replace("\n", "  \n"))
            if not use_kg:
                st.warning(
                    "No-KG mode is a placeholder baseline, not a second language model. "
                    "Do not interpret it as a valid LLM comparison."
                )
            if result["tool_calls"]:
                with st.expander("See the exact query result used"):
                    st.json(result["tool_calls"])

with tab_explain:
    st.header("Ontology, storage, and validation")
    st.markdown(
        """
        **Short version:** CSV files are the persistent data; the ontology describes what the data means;
        the loader builds a temporary RDF knowledge graph; queries traverse it; rules calculate risk and migration guidance.

        ```text
        NIST / pqm4 sources + disclosed synthetic inventory
                              |
                              v
        data/processed/*.csv  (stored on disk in this repo)
                              |
                              v
        kg/ontology.ttl + kg/loader.py  ->  RDFLib graph in memory
                              |
                              v
        kg/queries.py + kg/rules.py  ->  result + graph path + evidence
                              |
                              v
        Streamlit answer (deterministic local adapter; no Gemini call)
        ```
        """
    )
    st.subheader("Ontology: the vocabulary")
    st.write(
        "The ontology defines classes (types of things) and relations (how things connect). "
        "For example, `Application`, `Device`, `Protocol`, `Algorithm`, and `QuantumThreat` are classes. "
        "`runsOn`, `usesProtocol`, `implementsAlgorithm`, and `vulnerableTo` are relations."
    )
    st.code(
        "Application --runsOn--> Device --usesProtocol--> Protocol\n"
        "Protocol --implementsAlgorithm--> Algorithm --vulnerableTo--> QuantumThreat",
        language="text",
    )
    st.write(
        "QuantumGuard aligns some algorithm classes to the vendored STAC Algorithms Ontology. "
        "The STAC N3 vocabulary is loaded from `kg/vendor/stac.n3`; local algorithm classes "
        "are connected to STAC classes using `rdfs:subClassOf` and `skos:closeMatch`. "
        "This is reuse and extension, not a claim that STAC already models the application/device/quantum-risk domain. "
        "The CBOM-style fields (`primitive`, `parameter_set`, `nist_quantum_level`) are represented as data attributes; "
        "this project does not claim to import the complete CBOM ontology."
    )
    st.subheader("Knowledge graph: connected facts")
    st.write(
        "A graph stores each fact as a triple: **subject — relation — object**. "
        "Example: `app_smartmeter — runsOn — dev_esp32s3_01`. "
        "The graph makes multi-step queries possible: start at an application, follow its device and protocol, "
        "then inspect the algorithms and quantum threats."
    )
    st.subheader("Where data lives")
    st.markdown(
        """
        - **Persistent source of truth:** `data/processed/*.csv` on disk.
        - **Graph:** rebuilt in memory by `kg/loader.py` when a KG query runs; it is not saved as a database.
        - **No Neo4j:** no external graph server or cloud storage is involved in this version.
        - **Benchmarks:** read from `benchmarks.csv` by the hardware query. Cortex-M4 figures are proxies for ESP32-S3, not ESP32 measurements.
        - **Synthetic values:** application names, assignments, sensitivities, and several protocol edges describe a fictional organization.
        """
    )
    st.subheader("What validation does—and does not—prove")
    st.markdown(
        """
        - Before loading, strict CSV validation checks schema, IDs, duplicates, references, allowed values,
          numeric ranges, source fields, all 17 canonical algorithms, and the R1b status/level rule.
        - During graph construction, every relation is checked against its ontology domain and range;
          source citations are retained as RDF statement annotations.
        - The graph validation command checks the loaded graph and provenance coverage.
        - **These checks do not prove source facts are true.** A reviewer must compare values with the cited
          primary document. This project has no validated factual-accuracy percentage yet.
        - Benchmarks for ESP32-S3 are proxies; inventory assignments are synthetic. Do not describe them as
          measured deployment facts.
        """
    )
    st.code(
        "python data/validate_csv.py data/processed\n"
        "python kg/validate_graph.py data/processed\n"
        "python -m pytest -q",
        language="powershell",
    )
    quality_file = ROOT / "data" / "QUALITY.md"
    with st.expander("New data intake and accuracy protocol"):
        st.markdown(quality_file.read_text(encoding="utf-8"))
    st.subheader("How to read an answer")
    st.markdown(
        """
        - **Answer:** plain-language finding from the selected local query/rule.
        - **Graph path:** the connected entities that support an indirect finding. `Not available` means no path was returned or the question was not a graph-path query.
        - **Evidence:** CSV/benchmark source or rule used.
        - **Confidence:** proxy benchmark evidence is marked medium; it is not a statistical confidence score.
        """
    )
    st.warning(
        "The current query interface uses a deterministic intent router, not an LLM. "
        "The no-KG toggle is intentionally labeled as an unconfigured baseline. "
        "The generated CSV evaluation is not evidence of an LLM-vs-KG performance gain."
    )

with tab_data:
    st.header("Inspect the data and graph")
    dataset_name = st.selectbox(
        "CSV file",
        ["devices.csv", "applications.csv", "protocols.csv", "algorithms.csv", "edges.csv", "benchmarks.csv"],
    )
    dataset_path = ROOT / "data" / "processed" / dataset_name
    if dataset_path.exists():
        dataset = pd.read_csv(dataset_path)
        st.caption(f"{len(dataset)} rows from `{dataset_path.relative_to(ROOT)}`")
        st.dataframe(dataset, use_container_width=True)
    else:
        st.error(f"Missing processed data file: {dataset_name}")

    left, right = st.columns(2)
    with left:
        st.subheader("Vulnerable graph paths")
        try:
            vulnerable = get_vulnerable_assets()
            st.write(f"Found **{len(vulnerable)}** application/algorithm paths ending at Shor threat.")
            st.json(vulnerable[:10])
        except (OSError, KeyError, ValueError) as exc:
            st.error(f"Could not query the graph: {exc}")
    with right:
        st.subheader("Priority rules")
        try:
            st.dataframe(pd.DataFrame(prioritize_assets()), use_container_width=True)
        except (OSError, KeyError, ValueError) as exc:
            st.error(f"Could not calculate priority: {exc}")

    with st.expander("Build and inspect the RDF graph"):
        try:
            graph = load_graph(ROOT / "data" / "processed")
            st.write(f"**{len(graph)} RDF triples** loaded in memory.")
            st.caption("An RDF triple is one subject–predicate–object fact.")
        except (OSError, KeyError, ValueError) as exc:
            st.error(f"Graph load failed: {exc}")

    with st.expander("Data provenance and caveats"):
        source_file = ROOT / "data" / "SOURCES.md"
        st.markdown(source_file.read_text(encoding="utf-8"))
        provenance_file = ROOT / "data" / "provenance.csv"
        if provenance_file.exists():
            st.subheader("Structured source register")
            st.dataframe(pd.read_csv(provenance_file), use_container_width=True)
