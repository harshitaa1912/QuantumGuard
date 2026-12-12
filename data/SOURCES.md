# Data Sources

> **SYNTHETIC DATA DISCLOSURE:** `devices.csv`, `applications.csv`, `protocols.csv` and every edge with
> `source_doc = synthetic` describe a **fictional organization**. Device names, applications, data
> sensitivity/shelf-life values and protocol assignments are invented for the scenario. They are **not**
> manufacturer defaults and **not** verified deployments. Hardware RAM/flash of the underlying boards are real (see below).

| Source | Upstream URL | Local copy | Used in | Evidence / audit status |
|---|---|---|---|---|
| NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* | https://csrc.nist.gov/pubs/fips/203/final | `data/raw/fips203.pdf` | `algorithms.csv` standard and algorithm metadata | Primary standard; local PDF downloaded; claims still require row-level review |
| NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* | https://csrc.nist.gov/pubs/fips/204/final | `data/raw/fips204.pdf` | `algorithms.csv` standard and algorithm metadata | Primary standard; local PDF downloaded; claims still require row-level review |
| NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard* | https://csrc.nist.gov/pubs/fips/205/final | `data/raw/fips205.pdf` | `algorithms.csv` standard and algorithm metadata | Primary standard; local PDF downloaded; claims still require row-level review |
| NIST IR 8547, *Transition to Postquantum Cryptography Standards* | https://csrc.nist.gov/pubs/ir/8547/final | `data/raw/nist_ir8547.pdf` | Legacy quantum-risk classification context; mapping into project categories is an interpretation | Government publication; local PDF downloaded; not claimed as fully audited |
| pqm4 benchmark tables (cycles at 24 MHz, stack bytes) | https://github.com/mupq/pqm4/blob/master/benchmarks.md | `data/raw/pqm4/benchmarks.md` | `benchmarks.csv` via `data/extract_benchmarks.py` | Upstream measurements; 24 rows in the contract dataset |
| pqm4 board specifications and methodology | https://github.com/mupq/pqm4 | `data/raw/pqm4/` | Cortex-M4 device capacity and benchmark context | Project documentation; verify exact board revision before deployment |
| Espressif ESP32-S3 datasheet | https://documentation.espressif.com/esp32-s3_datasheet_en.html | `data/raw/esp32s3_datasheet.pdf` | ESP32-S3 hardware capacity | Manufacturer datasheet; local PDF downloaded; inventory assignment is synthetic |
| liboqs algorithm metadata | https://github.com/open-quantum-safe/liboqs/tree/main/docs/algorithms | `data/raw/liboqs/`, `data/raw/research/` | Research-only metadata; not used by the six contract CSVs | Secondary implementation metadata |
| QuantumGuard synthetic inventory | n/a | `data/processed/` | Device, application, protocol, and deployment relationships | Hand-written scenario data; not a real deployment |

For machine-readable dataset-to-source attribution, see [provenance.csv](provenance.csv).

The NIST and Espressif PDF copies are present under `data/raw/` for offline inspection.
Their presence does not itself verify that every claim in the curated CSVs is supported;
see [QUALITY.md](QUALITY.md) for the distinction between source availability,
structural validation, and factual review.

## Benchmark caveats (important for `check_hardware_fit`)
- All 24 benchmark rows are **Cortex-M4 measurements** (`cpu_class = cortex-m4`). For ESP32-S3 (`xtensa-lx7`) they are only a **proxy** -> `evidence_quality: "proxy"`. Nothing was measured on Xtensa or Cortex-A.
- `time_ms` is **derived**: average cycles / 24,000 (pqm4 measured at 24 MHz). It is not a wall-clock measurement on the target device.
- Implementation used everywhere: `clean` (portable PQClean C). Optimized `m4f` variants use different RAM/time and are available in `data/raw/pqm4/benchmarks.md`.
- SLH-DSA rows come from pqm4's **SPHINCS+ "simple"** results (predecessor of SLH-DSA, not byte-identical to FIPS 205) -> proxy.
- ML-DSA `sign` has highly variable runtime (see MIN/MAX in raw file); we store the AVERAGE.
- Not available -> no row: algorithms without published pqm4 numbers (RSA/ECC/DH/AES) have no benchmark rows.

## Known limitations
- 6 devices only; ESP32 (non-S3), Raspberry Pi 4, server and HSM specs are not yet verified from vendor docs.
- `edges.csv` has no LLM-extracted triples yet and no `supportedBy` (library) edges yet.
- Larger research dataset (16 algorithms, 27 parameter sets, 6 threats, 15 standards, migration candidates, 26 sources) lives in `data/raw/research/` in its own richer schema; it is **not** part of the frozen contract.
- CSV schema checks and ontology consistency checks do not prove that a cited claim is factually correct. Factual accuracy still requires source-by-source human review; the downloaded PDFs have not yet been audited claim by claim.
