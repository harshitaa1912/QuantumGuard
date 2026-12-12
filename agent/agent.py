"""Turn local knowledge-graph query results into readable findings."""

from pathlib import Path
import re
from typing import Any

import pandas as pd

from agent.tools import (
    check_hardware_fit,
    get_dependency_path,
    get_vulnerable_assets,
    prioritize_assets,
    recommend_migration,
)

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data" / "processed"

ALGORITHM_ALIASES = {
    "rsa": "algo_rsa2048",
    "rsa-2048": "algo_rsa2048",
    "dh": "algo_dh2048",
    "diffie-hellman": "algo_dh2048",
    "ecdh": "algo_ecdh_p256",
    "ecdh p-256": "algo_ecdh_p256",
    "x25519": "algo_x25519",
    "ecdsa": "algo_ecdsa_p256",
    "ecdsa p-256": "algo_ecdsa_p256",
    "ed25519": "algo_ed25519",
    "ml-kem-512": "algo_mlkem512",
    "mlkem-512": "algo_mlkem512",
    "ml-kem": "algo_mlkem768",
    "mlkem": "algo_mlkem768",
    "ml-kem-768": "algo_mlkem768",
    "mlkem-768": "algo_mlkem768",
    "ml-kem-1024": "algo_mlkem1024",
    "mlkem-1024": "algo_mlkem1024",
    "ml-dsa-44": "algo_mldsa44",
    "mldsa-44": "algo_mldsa44",
    "ml-dsa": "algo_mldsa65",
    "mldsa": "algo_mldsa65",
    "ml-dsa-65": "algo_mldsa65",
    "mldsa-65": "algo_mldsa65",
    "ml-dsa-87": "algo_mldsa87",
    "mldsa-87": "algo_mldsa87",
    "slh-dsa-128s": "algo_slhdsa_128s",
    "slh-dsa-128f": "algo_slhdsa_128f",
    "aes-128": "algo_aes128",
    "aes-256": "algo_aes256",
    "sha-256": "algo_sha256",
}


def _read_csv(filename: str) -> pd.DataFrame:
    return pd.read_csv(DATA_DIR / filename)


def _display_name(entity_id: str, filename: str, id_column: str) -> str:
    frame = _read_csv(filename)
    match = frame.loc[frame[id_column].astype(str) == entity_id]
    return str(match.iloc[0]["name"]) if not match.empty else entity_id


def _find_algorithm(question: str) -> str | None:
    normalized = question.lower().replace("–", "-")
    for alias in sorted(ALGORITHM_ALIASES, key=len, reverse=True):
        if alias in normalized:
            return ALGORITHM_ALIASES[alias]
    return None


def _find_application(question: str) -> str | None:
    normalized = re.sub(r"[^a-z0-9_ ]", " ", question.lower())
    applications = _read_csv("applications.csv")
    for row in applications.itertuples(index=False):
        if str(row.app_id).lower() in normalized:
            return str(row.app_id)
        name = str(row.name).lower()
        if name in normalized or name.replace(" ", "") in normalized.replace(" ", ""):
            return str(row.app_id)
    if "smartmeter" in normalized or "smart meter" in normalized:
        return "app_smartmeter" if "app_smartmeter" in set(applications["app_id"]) else None
    return None


def _find_device(question: str, app_id: str | None) -> str:
    normalized = question.lower()
    devices = _read_csv("devices.csv")
    for row in devices.itertuples(index=False):
        if str(row.device_id).lower() in normalized or str(row.name).split(" (")[0].lower() in normalized:
            return str(row.device_id)
    if app_id:
        applications = _read_csv("applications.csv")
        match = applications.loc[applications["app_id"].astype(str) == app_id]
        if not match.empty:
            return str(match.iloc[0]["runs_on_device"])
    return str(devices.iloc[0]["device_id"])


def _format(answer: str, path: list[str], evidence: str, confidence: str) -> str:
    path_text = " -> ".join(path) if path else "Not available"
    return (
        f"Answer: {answer}\n"
        f"Graph path: {path_text}\n"
        f"Evidence: {evidence}\n"
        f"Confidence: {confidence}"
    )


def _tool_call(name: str, args: dict[str, Any], result: Any) -> dict[str, Any]:
    return {"name": name, "args": args, "result": result}


def _kg_answer(question: str) -> tuple[str, list[str], str, str, list[dict[str, Any]]]:
    lower = question.lower()
    calls: list[dict[str, Any]] = []
    app_id = _find_application(question)
    algo_id = _find_algorithm(question)

    if any(term in lower for term in ("priorit", "risk score", "hndl", "harvest")):
        result = prioritize_assets()
        calls.append(_tool_call("prioritize_assets", {}, result))
        if "hndl" in lower or "harvest" in lower:
            risky = [item for item in result if item["hndl_risk"]]
            labels = [
                _display_name(item["asset"], "applications.csv", "app_id")
                for item in risky
            ]
            answer = "HNDL risk is flagged for: " + (", ".join(labels) if labels else "no applications") + "."
            if app_id:
                row = next((item for item in risky if item["asset"] == app_id), None)
                answer += f" {_display_name(app_id, 'applications.csv', 'app_id')}: " + (
                    "risk is present." if row else "risk is not flagged."
                )
        elif app_id:
            row = next((item for item in result if item["asset"] == app_id), None)
            if row is None:
                return f"No priority data found for {app_id}.", [], "processed applications.csv; rules R5-R6", "low", calls
            name = _display_name(app_id, "applications.csv", "app_id")
            answer = (
                f"{name} has priority score {row['score']:.1f} ({row['tier']}). "
                f"HNDL risk: {'yes' if row['hndl_risk'] else 'no'}. "
                f"Score = sensitivity {row['breakdown']['sensitivity']} x "
                f"shelf life {row['breakdown']['shelf_life_years']} years x "
                f"exposure {row['breakdown']['exposure']}."
            )
        elif any(term in lower for term in ("calculate", "calculated", "formula")):
            answer = (
                "Priority score = data sensitivity (1-5) x data shelf life in years x exposure. "
                "Exposure is 1.2 for internet-facing applications and 1.0 otherwise. "
                "HNDL risk is true when shelf life + 3-year migration assumption > 10-year CRQC assumption."
            )
        else:
            top = result[0]
            name = _display_name(top["asset"], "applications.csv", "app_id")
            answer = f"{name} ({top['asset']}) is highest priority at {top['score']:.1f} ({top['tier']}); HNDL risk: {'yes' if top['hndl_risk'] else 'no'}."
            answer += " Priority scores: " + "; ".join(
                f"{_display_name(item['asset'], 'applications.csv', 'app_id')} {item['score']:.1f}"
                for item in result
            ) + "."
        return answer, [], "processed applications.csv; rules R5-R6", "high", calls

    if "fit" in lower and any(term in lower for term in ("no candidate", "nothing", "no pqc", "what if")):
        answer = (
            "If no post-quantum candidate fits the available RAM, the contract recommends "
            "strategy_defer_and_isolate: isolate the asset and defer migration until a suitable option is available."
        )
        return answer, [], "Migration rule R4", "high", calls

    if any(term in lower for term in ("hardware", "ram", "fit", "benchmark")):
        algo_id = algo_id or "algo_mldsa65"
        device_id = _find_device(question, app_id)
        result = check_hardware_fit(device_id, algo_id)
        calls.append(_tool_call(
            "check_hardware_fit",
            {"device_id": device_id, "algo_id": algo_id},
            result,
        ))
        if "error" in result:
            return f"Could not check hardware fit: {result['error']} ({result['id']}).", [], "processed CSVs", "low", calls
        algorithm_name = _display_name(algo_id, "algorithms.csv", "algo_id")
        device_name = _display_name(device_id, "devices.csv", "device_id")
        if result["fits"] is None:
            answer = f"Fit is unknown: there is no benchmark row for {algorithm_name}. I will not guess."
        else:
            answer = (
                f"{algorithm_name} {'fits' if result['fits'] else 'does not fit'} {device_name} "
                f"under the 50% RAM-headroom assumption: {result['ram_needed_kb']:.2f} KB needed, "
                f"{result['ram_usable_kb']:.2f} KB usable."
            )
        answer += f" Evidence quality: {result['evidence_quality']}. {result['evidence']}."
        return answer, [], str(result.get("source") or "No benchmark source available"), (
            "medium" if result["evidence_quality"] == "proxy" else "high"
        ), calls

    if any(term in lower for term in ("migrat", "replace", "replacement", "recommend")) and algo_id:
        device_id = _find_device(question, app_id)
        result = recommend_migration(algo_id, device_id)
        calls.append(_tool_call(
            "recommend_migration",
            {"algo_id": algo_id, "device_id": device_id},
            result,
        ))
        if "error" in result:
            return f"Could not create a migration recommendation: {result['error']} ({result['id']}).", [], "processed CSVs", "low", calls
        current_name = _display_name(algo_id, "algorithms.csv", "algo_id")
        recommended_id = result["recommended"]
        if recommended_id is None:
            answer = f"No measured or proxy-supported candidate can be recommended for {current_name}; defer and isolate."
            path = [algo_id]
        else:
            recommended_name = _display_name(recommended_id, "algorithms.csv", "algo_id")
            answer = (
                f"Replace {current_name} with {recommended_name} ({result['standard']}). "
                f"Use a hybrid classical + PQC transition by default. "
                f"Hardware fit evidence: {result['evidence_quality']}."
            )
            path = [algo_id, recommended_id]
        return answer, path, result["why"], "medium" if result["evidence_quality"] == "proxy" else "high", calls

    if app_id and any(term in lower for term in ("vulnerab", "depend", "path", "risk", "algorithm", "protocol")):
        result = get_dependency_path(app_id)
        calls.append(_tool_call("get_dependency_path", {"app_id": app_id}, result))
        if "error" in result:
            return f"Could not find {app_id}: {result['error']}.", [], "processed applications.csv", "low", calls
        if not result["paths"]:
            return f"No Shor-vulnerable algorithm path was found for {_display_name(app_id, 'applications.csv', 'app_id')}.", [], "RDF graph query over processed CSV data", "high", calls
        path_names = []
        for path in result["paths"]:
            readable = []
            for entity_id in path:
                if entity_id.startswith("algo_"):
                    readable.append(_display_name(entity_id, "algorithms.csv", "algo_id"))
                elif entity_id.startswith("proto_"):
                    readable.append(_display_name(entity_id, "protocols.csv", "protocol_id"))
                elif entity_id.startswith("dev_"):
                    readable.append(_display_name(entity_id, "devices.csv", "device_id"))
                elif entity_id.startswith("app_"):
                    readable.append(_display_name(entity_id, "applications.csv", "app_id"))
                else:
                    readable.append("Shor quantum threat")
            path_names.append(" -> ".join(readable))
        answer = (
            f"{_display_name(app_id, 'applications.csv', 'app_id')} has {len(result['paths'])} "
            f"vulnerability path(s): " + "; ".join(path_names) + ". "
            "The application inherits the algorithm risk through its device and protocol (rule R2)."
        )
        return answer, result["paths"][0], "processed CSV relationships; RDF graph query; rule R2", "high", calls

    if algo_id:
        algorithms = _read_csv("algorithms.csv")
        match = algorithms.loc[algorithms["algo_id"].astype(str) == algo_id]
        if match.empty:
            return f"No algorithm record found for {algo_id}.", [], "processed algorithms.csv", "low", calls
        row = match.iloc[0]
        standard = str(row["standard"]).replace("std_fips", "FIPS ") if pd.notna(row["standard"]) and row["standard"] else "no FIPS standard recorded"
        replacement_id = str(row["replaced_by"]) if pd.notna(row["replaced_by"]) and row["replaced_by"] else None
        replacement = _display_name(replacement_id, "algorithms.csv", "algo_id") if replacement_id else "no replacement recorded"
        status_text = {
            "vulnerable": "quantum-vulnerable",
            "safe": "marked quantum-safe",
            "reduced": "has reduced quantum security",
        }[str(row["quantum_status"])]
        answer = (
            f"{row['name']} is {status_text}. Type: {row['type']}; family: {row['family']}; "
            f"NIST quantum level: {int(row['nist_quantum_level'])}; standard: {standard}; "
            f"replacement: {replacement}."
        )
        if row["quantum_status"] == "vulnerable":
            path = [algo_id, "threat_shor"]
        elif row["quantum_status"] == "reduced":
            path = [algo_id, "threat_grover"]
        else:
            path = [algo_id]
        return answer, path, "processed algorithms.csv; NIST FIPS metadata", "high", calls

    if any(term in lower for term in ("which applications", "all vulnerable", "vulnerable assets", "which protocols")):
        result = get_vulnerable_assets()
        calls.append(_tool_call("get_vulnerable_assets", {}, result))
        if "protocol" in lower:
            protocol_ids = sorted({
                item["path"][2] for item in result if len(item.get("path", [])) > 2
            })
            labels = [
                _display_name(protocol_id, "protocols.csv", "protocol_id")
                for protocol_id in protocol_ids
            ]
            answer = "Protocol configurations with Shor-vulnerable algorithms: " + (
                "; ".join(labels) if labels else "none found"
            ) + "."
            return answer, [], "RDF graph query over processed CSV data", "high", calls
        assets = sorted({item["asset"] for item in result})
        labels = [_display_name(asset, "applications.csv", "app_id") for asset in assets]
        answer = "Applications with a Shor-vulnerable algorithm path: " + (", ".join(labels) if labels else "none found") + "."
        return answer, [], "RDF graph query over processed CSV data", "high", calls

    return (
        "I could not identify the application, algorithm, or question type. Try asking about a named algorithm "
        "(for example ECDH, RSA, ML-KEM-768), application (Smart Meter Telemetry), hardware fit, migration, or priority.",
        [], "No query was run", "low", calls,
    )


def run_agent(question: str, use_kg: bool = True) -> dict[str, Any]:
    if not question.strip():
        return {
            "answer": _format("Enter a question to begin.", [], "No evidence", "low"),
            "tool_calls": [],
            "graph_path": [],
            "mode": "kg" if use_kg else "nokg",
        }

    if not use_kg:
        answer = (
            "The no-KG baseline is not an independent AI model in this build. "
            "Without an external model, I cannot produce a fair no-KG answer; "
            "the project-specific data and graph are intentionally not queried."
        )
        return {
            "answer": _format(answer, [], "No-KG baseline is not configured", "low"),
            "tool_calls": [],
            "graph_path": [],
            "mode": "nokg",
        }

    try:
        answer, path, evidence, confidence, calls = _kg_answer(question)
    except (OSError, KeyError, ValueError, IndexError) as exc:
        answer = f"Could not answer from the local data: {exc}"
        path, evidence, confidence, calls = [], "Local data/query error", "low", []

    return {
        "answer": _format(answer, path, evidence, confidence),
        "tool_calls": calls,
        "graph_path": path,
        "mode": "kg",
    }
