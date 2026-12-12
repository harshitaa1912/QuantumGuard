# Data quality, accuracy, and new-data workflow

## What “accuracy” currently means

This project does **not** have a defensible single accuracy percentage yet. The
current checks establish structural and logical consistency, not truth against the
real world:

1. **CSV validation** checks exact contract headers, identifier formats and
   uniqueness, allowed values, numeric ranges, foreign keys, required source
   citations, canonical algorithm coverage, and the R1b status/security-level
   consistency.
2. **Graph validation** loads the STAC vocabulary and QuantumGuard ontology,
   verifies domain/range for every loaded relation, and checks that every relation
   has a citation annotation.
3. **Regression tests** check known outputs against the project's golden fixture.
4. **Factual accuracy** still requires a person to verify each claim against its
   cited primary source. A valid foreign key or graph path does not prove that the
   synthetic inventory is a real deployment.

The evaluation scores are substring diagnostics over a small question set. They are
not semantic accuracy, and there is no configured independent language-model
baseline. Do not present them as proof that the KG improves model accuracy.

## Evidence classes

| Class | Example | What can be claimed |
|---|---|---|
| Primary source | NIST FIPS publication, manufacturer datasheet | The cited source publishes the referenced standard/specification; verify exact field against it |
| Upstream measurement | pqm4 Cortex-M4 benchmark | Reported value for the recorded implementation/CPU class |
| Proxy | pqm4 Cortex-M4 figure applied to ESP32-S3 | A rough comparison only; not measured on ESP32-S3 |
| Synthetic | Application/device assignment, sensitivity, protocol edge | A fictional scenario input, not a real-world fact |
| Derived | `runsOn`, `vulnerableTo`, priority score | Reproducible result of specified input columns/rules |
| Assumption | RAM headroom, CRQC horizon, migration duration | A tunable project assumption, not measured evidence |

`data/provenance.csv` is the dataset-to-source registry. Individual curated edges
also have `source_doc` in `edges.csv`; benchmark rows carry their own `source` URL.
The loader retains relation citations as RDF statement annotations. Benchmark rows
remain in CSV and are not benchmark nodes in the current graph.

## Adding a new data batch safely

Do not edit `data/processed/` directly from an unverified source.

1. Create a staging folder and place a **complete snapshot** of all six CSV files
   there. Preserve the contract headers and canonical IDs. For an incremental
   update, first copy the current processed snapshot, then apply the update there.
2. Add/update the relevant source mapping in `data/provenance.csv`. Every curated
   edge needs its own `source_doc`; every benchmark row needs a source URL.
3. Run strict checks (requires all 17 canonical algorithms):

   ```powershell
   python data/validate_csv.py data/staging/<batch>
   python kg/validate_graph.py data/staging/<batch>
   python -m pytest -q
   ```

4. Resolve all failures. Review the cited document and values manually; the validator
   cannot fetch a URL and decide whether its content supports a claim.
5. Compare the new graph paths and query results with the expected change, obtain
   human review, then promote the complete validated snapshot to `data/processed/`.
   The loader repeats CSV validation on every build, so invalid data is rejected
   instead of silently entering the graph.

The loader currently builds an in-memory graph. Promoting a CSV snapshot changes
the next graph build; it does not update a remote database.

## Reviewer-ready accuracy statement

> “We validate schema, IDs, foreign keys, allowed values, quantum-status consistency,
> ontology domain/range, and provenance coverage before loading. Our current
> evaluation is a regression/substring diagnostic, not a measured factual-accuracy
> percentage. NIST standard metadata is source-backed; pqm4 hardware values are
> CPU-specific, ESP32-S3 results are proxies; inventory relationships are explicitly
> synthetic. We need an independently adjudicated gold set and source audit before
> reporting an accuracy metric.”
