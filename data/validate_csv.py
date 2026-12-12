"""Validate contract CSVs before loading them into the knowledge graph."""

import argparse
import csv
import math
import re
import sys
from pathlib import Path


SCHEMAS = {
    "devices.csv": ("device_id,name,ram_kb,flash_kb,cpu_class,criticality").split(","),
    "applications.csv": (
        "app_id,name,runs_on_device,data_sensitivity,data_shelf_life_years,internet_facing"
    ).split(","),
    "protocols.csv": "protocol_id,name,version".split(","),
    "algorithms.csv": (
        "algo_id,name,type,family,quantum_status,replaced_by,standard,"
        "parent_class,primitive,nist_quantum_level"
    ).split(","),
    "edges.csv": "source_id,relation,target_id,source_doc".split(","),
    "benchmarks.csv": "algo_id,cpu_class,operation,ram_used_kb,time_ms,source".split(","),
}
OPTIONAL_COLUMNS = {"algorithms.csv": {"parameter_set"}}
CPU_CLASSES = {"xtensa-lx7", "cortex-m4", "cortex-m33", "arm-a72", "x86-64", "hsm"}
CRITICALITIES = {"low", "medium", "high", "critical"}
ALGORITHM_TYPES = {"key_exchange", "kem", "signature", "symmetric", "hash"}
FAMILIES = {"rsa", "ecc", "dh", "lattice", "hash_based", "symmetric"}
PARENT_CLASSES = {"AsymmetricAlgorithm", "DigitalSignature", "EncryptionAlgorithm", "HashFunction"}
PRIMITIVES = {"key-agree", "kem", "signature", "block-cipher", "hash"}
QUANTUM_STATUSES = {"vulnerable", "safe", "reduced"}
OPERATIONS = {"keygen", "encaps", "decaps", "sign", "verify"}
PROVENANCE_COLUMNS = [
    "dataset", "field_or_rows", "source_name", "source_url",
    "evidence_class", "how_used", "limitations",
]
STANDARDS = {"std_fips203", "std_fips204", "std_fips205"}
CANONICAL_ALGORITHMS = {
    "algo_rsa2048", "algo_dh2048", "algo_ecdh_p256", "algo_x25519",
    "algo_ecdsa_p256", "algo_ed25519", "algo_mlkem512", "algo_mlkem768",
    "algo_mlkem1024", "algo_mldsa44", "algo_mldsa65", "algo_mldsa87",
    "algo_slhdsa_128s", "algo_slhdsa_128f", "algo_aes128", "algo_aes256",
    "algo_sha256",
}
PREFIXES = {
    "device_id": "dev_", "app_id": "app_", "protocol_id": "proto_",
    "algo_id": "algo_", "standard": "std_",
}
ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")


def _read_csv(directory: Path, filename: str, errors: list[str]) -> list[dict[str, str]]:
    path = directory / filename
    if not path.is_file():
        errors.append(f"{filename}: required file is missing")
        return []
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                errors.append(f"{filename}: header row is missing")
                return []
            expected = SCHEMAS[filename]
            actual = reader.fieldnames
            allowed = [expected, expected + sorted(OPTIONAL_COLUMNS.get(filename, set()))]
            if actual not in allowed:
                errors.append(
                    f"{filename}: expected exact columns {expected}"
                    f" (optional: {sorted(OPTIONAL_COLUMNS.get(filename, set()))}), got {actual}"
                )
                return []
            rows = list(reader)
            if any(None in row for row in rows):
                errors.append(f"{filename}: one or more rows contain extra columns")
            return rows
    except (OSError, UnicodeError, csv.Error) as exc:
        errors.append(f"{filename}: cannot read CSV: {exc}")
        return []


def _valid_id(value: str, prefix: str, location: str, errors: list[str]) -> None:
    if not value.startswith(prefix) or value == prefix or not ID_PATTERN.fullmatch(value):
        errors.append(f"{location}: invalid ID {value!r}; expected {prefix}<lowercase_name>")


def _number(row: dict[str, str], field: str, location: str, errors: list[str],
            *, integer: bool = False, minimum: float = 0) -> float | None:
    try:
        value = float(row[field])
        if not math.isfinite(value) or value < minimum or (integer and not value.is_integer()):
            raise ValueError
        return value
    except (KeyError, TypeError, ValueError):
        kind = "integer" if integer else "number"
        errors.append(f"{location}: {field} must be a {kind} >= {minimum}")
        return None


def validate_csv_directory(directory: str | Path, require_canonical: bool = False) -> list[str]:
    """Return all schema and row-level validation errors for one dataset directory."""
    data_dir = Path(directory)
    errors: list[str] = []
    data = {filename: _read_csv(data_dir, filename, errors) for filename in SCHEMAS}
    _validate_provenance_registry(errors)

    id_columns = ("device_id", "app_id", "protocol_id", "algo_id")
    seen_by_column: dict[str, set[str]] = {}
    for filename, column in (
        ("devices.csv", "device_id"), ("applications.csv", "app_id"),
        ("protocols.csv", "protocol_id"), ("algorithms.csv", "algo_id"),
    ):
        seen: set[str] = set()
        for line, row in enumerate(data[filename], start=2):
            value = row.get(column, "")
            _valid_id(value, PREFIXES[column], f"{filename}:{line}", errors)
            if value in seen:
                errors.append(f"{filename}:{line}: duplicate {column} {value}")
            seen.add(value)
        seen_by_column[column] = seen

    devices = {row.get("device_id", ""): row for row in data["devices.csv"]}
    applications = {row.get("app_id", ""): row for row in data["applications.csv"]}
    protocols = {row.get("protocol_id", ""): row for row in data["protocols.csv"]}
    algorithms = {row.get("algo_id", ""): row for row in data["algorithms.csv"]}
    all_entity_ids = set().union(*seen_by_column.values())

    if require_canonical:
        missing = CANONICAL_ALGORITHMS - set(algorithms)
        if missing:
            errors.append(f"algorithms.csv: missing canonical algorithm IDs: {', '.join(sorted(missing))}")

    for line, row in enumerate(data["devices.csv"], start=2):
        where = f"devices.csv:{line}"
        if not row.get("name", "").strip():
            errors.append(f"{where}: name must not be empty")
        _number(row, "ram_kb", where, errors, integer=True, minimum=1)
        _number(row, "flash_kb", where, errors, integer=True, minimum=1)
        if row.get("cpu_class") not in CPU_CLASSES:
            errors.append(f"{where}: unsupported cpu_class {row.get('cpu_class')!r}")
        if row.get("criticality") not in CRITICALITIES:
            errors.append(f"{where}: unsupported criticality {row.get('criticality')!r}")

    for line, row in enumerate(data["applications.csv"], start=2):
        where = f"applications.csv:{line}"
        if row.get("runs_on_device") not in devices:
            errors.append(f"{where}: unknown runs_on_device {row.get('runs_on_device')!r}")
        if not row.get("name", "").strip():
            errors.append(f"{where}: name must not be empty")
        sensitivity = _number(row, "data_sensitivity", where, errors, integer=True, minimum=1)
        if sensitivity is not None and sensitivity > 5:
            errors.append(f"{where}: data_sensitivity must be between 1 and 5")
        _number(row, "data_shelf_life_years", where, errors, integer=True, minimum=0)
        if row.get("internet_facing") not in {"yes", "no"}:
            errors.append(f"{where}: internet_facing must be lowercase yes or no")

    for line, row in enumerate(data["protocols.csv"], start=2):
        where = f"protocols.csv:{line}"
        if not row.get("name", "").strip() or not row.get("version", "").strip():
            errors.append(f"{where}: name and version must not be empty")

    for line, row in enumerate(data["algorithms.csv"], start=2):
        where = f"algorithms.csv:{line}"
        if not row.get("name", "").strip():
            errors.append(f"{where}: name must not be empty")
        if row.get("type") not in ALGORITHM_TYPES:
            errors.append(f"{where}: unsupported type {row.get('type')!r}")
        if row.get("family") not in FAMILIES:
            errors.append(f"{where}: unsupported family {row.get('family')!r}")
        if row.get("quantum_status") not in QUANTUM_STATUSES:
            errors.append(f"{where}: unsupported quantum_status {row.get('quantum_status')!r}")
        if row.get("parent_class") not in PARENT_CLASSES:
            errors.append(f"{where}: unsupported parent_class {row.get('parent_class')!r}")
        if row.get("primitive") not in PRIMITIVES:
            errors.append(f"{where}: unsupported primitive {row.get('primitive')!r}")
        level = _number(row, "nist_quantum_level", where, errors, integer=True, minimum=0)
        if level is not None and level > 5:
            errors.append(f"{where}: nist_quantum_level must be between 0 and 5")
        elif level is not None and ((row.get("quantum_status") == "vulnerable") != (level == 0)):
            errors.append(f"{where}: R1b mismatch between quantum_status and nist_quantum_level")
        replacement = row.get("replaced_by", "")
        if replacement and replacement not in algorithms:
            errors.append(f"{where}: unknown replaced_by {replacement!r}")
        if replacement == row.get("algo_id"):
            errors.append(f"{where}: algorithm cannot replace itself")
        standard = row.get("standard", "")
        if standard and standard not in STANDARDS:
            errors.append(f"{where}: unsupported standard {standard!r}")

    allow_stub_placeholders = data_dir.name.lower() == "stub"
    relation_endpoints = {
        "usesProtocol": ({"dev_"}, {"proto_"}),
        "implementsAlgorithm": ({"proto_"}, {"algo_"}),
        "supportedBy": ({"algo_"}, {"lib_"}),
        "requiresRam": ({"algo_"}, {"dev_"}),
    }
    for line, row in enumerate(data["edges.csv"], start=2):
        where = f"edges.csv:{line}"
        relation = row.get("relation", "")
        if relation not in relation_endpoints:
            errors.append(f"{where}: unsupported relation {relation!r}")
            continue
        source_id = row.get("source_id", "")
        target_id = row.get("target_id", "")
        source_prefixes, target_prefixes = relation_endpoints[relation]
        if source_id not in all_entity_ids:
            errors.append(f"{where}: unknown source_id {source_id!r}")
        if not any(source_id.startswith(prefix) for prefix in source_prefixes):
            errors.append(f"{where}: {relation} has invalid source type {source_id!r}")
        is_declared_library = relation == "supportedBy" and target_id.startswith("lib_")
        known_targets = all_entity_ids | ({target_id} if is_declared_library else set())
        if is_declared_library:
            _valid_id(target_id, "lib_", where, errors)
        if target_id not in known_targets:
            errors.append(f"{where}: unknown target_id {target_id!r}")
        if not any(target_id.startswith(prefix) for prefix in target_prefixes):
            errors.append(f"{where}: {relation} has invalid target type {target_id!r}")
        if not row.get("source_doc", "").strip():
            errors.append(f"{where}: source_doc is required")
        if row.get("source_doc") == "PLACEHOLDER" and not allow_stub_placeholders:
            errors.append(f"{where}: PLACEHOLDER is not acceptable provenance")

    for line, row in enumerate(data["benchmarks.csv"], start=2):
        where = f"benchmarks.csv:{line}"
        if row.get("algo_id") not in algorithms:
            errors.append(f"{where}: unknown algo_id {row.get('algo_id')!r}")
        if row.get("cpu_class") not in CPU_CLASSES:
            errors.append(f"{where}: unsupported cpu_class {row.get('cpu_class')!r}")
        if row.get("operation") not in OPERATIONS:
            errors.append(f"{where}: unsupported operation {row.get('operation')!r}")
        _number(row, "ram_used_kb", where, errors, minimum=0)
        _number(row, "time_ms", where, errors, minimum=0)
        source = row.get("source", "").strip()
        if not source or (source == "PLACEHOLDER" and not allow_stub_placeholders):
            errors.append(f"{where}: a real source is required")

    if not data_dir.is_dir():
        errors.insert(0, f"Dataset directory does not exist: {data_dir}")
    return errors


def _validate_provenance_registry(errors: list[str]) -> None:
    registry_path = Path(__file__).resolve().with_name("provenance.csv")
    if not registry_path.is_file():
        errors.append("data/provenance.csv: source registry is missing")
        return
    try:
        with registry_path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames != PROVENANCE_COLUMNS:
                errors.append(
                    f"data/provenance.csv: expected columns {PROVENANCE_COLUMNS}, got {reader.fieldnames}"
                )
                return
            rows = list(reader)
    except (OSError, UnicodeError, csv.Error) as exc:
        errors.append(f"data/provenance.csv: cannot read source registry: {exc}")
        return

    covered_datasets = set()
    for line, row in enumerate(rows, start=2):
        where = f"data/provenance.csv:{line}"
        dataset = row.get("dataset", "")
        covered_datasets.add(dataset)
        for field in ("dataset", "field_or_rows", "source_name", "evidence_class", "how_used", "limitations"):
            if not row.get(field, "").strip():
                errors.append(f"{where}: {field} must not be empty")
        url = row.get("source_url", "").strip()
        if url and not url.startswith(("https://", "http://")):
            errors.append(f"{where}: source_url must be a URL or empty for synthetic/assumption data")
    missing = {f for f in SCHEMAS} - covered_datasets
    if missing:
        errors.append(f"data/provenance.csv: no source mapping for {', '.join(sorted(missing))}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default="data/processed")
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="allow fewer than the 17 canonical algorithms (for focused tests only)",
    )
    args = parser.parse_args()
    errors = validate_csv_directory(args.directory, require_canonical=not args.allow_partial)
    if errors:
        print(f"{args.directory} -> FAIL ({len(errors)} issue(s))")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(f"{args.directory} -> PASS (schema, IDs, references, enums, provenance, R1b)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
