# QuantumGuard
An ontology-driven post-quantum cryptographic risk knowledge graph and data pipeline

## Run

```powershell
python -m pip install -r requirements.txt
python -m streamlit run app/streamlit_app.py
```

Open the **How it works** tab in the app for an explanation of the ontology, graph,
data storage, provenance, and answer format. Read [docs/PROJECT_GUIDE.md](docs/PROJECT_GUIDE.md)
for a reviewer walkthrough, and [data/QUALITY.md](data/QUALITY.md) for validation,
accuracy limitations, and the new-data workflow.

This project uses local CSV source data, builds the RDF graph in memory, and exposes
deterministic queries. It does not require Gemini credentials or Neo4j.

### Validate data and tests

```powershell
python data/validate_csv.py data/processed
python data/validate_csv.py data/stub
python kg/validate_graph.py data/processed
python -m pytest -q
python eval/run_eval.py
```
