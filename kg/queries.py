from pathlib import Path
import pandas as pd
from kg.loader import load_graph
from kg.rules import RAM_HEADROOM, MIGRATION_YEARS, CRQC_YEARS, priority_score, priority_tier, hndl_risk

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data" / "processed"

def _read(name: str) -> pd.DataFrame:
    path = DATA_DIR / name
    return pd.read_csv(path) if path.exists() else pd.DataFrame()

def _load_graph():
    production_data = (ROOT / "data" / "processed").resolve()
    return load_graph(DATA_DIR, require_canonical=DATA_DIR.resolve() == production_data)

def _short(value: str) -> str:
    return str(value).rsplit("#", 1)[-1]

def list_entities(entity_type: str) -> list[dict]:
    spec = {
        "device": ("devices.csv", "device_id"),
        "application": ("applications.csv", "app_id"),
        "protocol": ("protocols.csv", "protocol_id"),
        "algorithm": ("algorithms.csv", "algo_id"),
    }
    if entity_type not in spec:
        return {"error": "bad_input", "id": entity_type}
    filename, id_column = spec[entity_type]
    frame = _read(filename)
    if frame.empty:
        return {"error": "no_data", "id": entity_type}
    return [{"id": str(row[id_column]), "name": str(row["name"])} for _, row in frame.iterrows()]

def get_vulnerable_assets() -> list[dict]:
    graph = _load_graph()
    query = """
    PREFIX qg: <http://quantumguard.example/onto#>
    SELECT ?app ?dev ?proto ?algo WHERE {
      ?app qg:runsOn ?dev .
      ?dev qg:usesProtocol ?proto .
      ?proto qg:implementsAlgorithm ?algo .
      ?algo qg:vulnerableTo qg:threat_shor .
    }"""
    result = []
    for row in graph.query(query):
        result.append({
            "asset": _short(row.app), "algo": _short(row.algo),
            "path": [_short(row.app), _short(row.dev), _short(row.proto), _short(row.algo), "threat_shor"],
        })
    return result

def get_dependency_path(app_id: str) -> dict:
    apps = _read("applications.csv")
    if not isinstance(app_id, str) or not app_id:
        return {"error": "bad_input", "id": app_id}
    if apps.empty or app_id not in set(apps["app_id"].astype(str)):
        return {"error": "not_found", "id": app_id}
    graph = _load_graph()
    query = f"""
    PREFIX qg: <http://quantumguard.example/onto#>
    SELECT ?dev ?proto ?algo WHERE {{
      qg:{app_id} qg:runsOn ?dev .
      ?dev qg:usesProtocol ?proto .
      ?proto qg:implementsAlgorithm ?algo .
      ?algo qg:vulnerableTo qg:threat_shor .
    }}"""
    paths = [[app_id, _short(row.dev), _short(row.proto), _short(row.algo), "threat_shor"]
             for row in graph.query(query)]
    return {"app": app_id, "vulnerable": bool(paths), "paths": paths,
            "reason": "Application inherits quantum vulnerability via protocol configuration (rule R2)"}

def check_hardware_fit(device_id: str, algo_id: str) -> dict:
    devices = _read("devices.csv")
    algorithms = _read("algorithms.csv")
    benchmarks = _read("benchmarks.csv")
    if devices.empty or algorithms.empty:
        return {"error": "no_data", "id": f"{device_id},{algo_id}"}
    device_rows = devices.loc[devices["device_id"].astype(str) == device_id]
    algorithm_rows = algorithms.loc[algorithms["algo_id"].astype(str) == algo_id]
    if device_rows.empty:
        return {"error": "not_found", "id": device_id}
    if algorithm_rows.empty:
        return {"error": "not_found", "id": algo_id}
    device = device_rows.iloc[0]
    matches = benchmarks.loc[benchmarks["algo_id"].astype(str) == algo_id] if not benchmarks.empty else pd.DataFrame()
    usable = float(int(device["ram_kb"]) * RAM_HEADROOM)
    if matches.empty:
        return {"device": device_id, "algo": algo_id, "fits": None,
                "ram_needed_kb": None, "ram_usable_kb": usable,
                "ram_total_kb": int(device["ram_kb"]), "evidence_quality": "none",
                "evidence": "No benchmark available", "source": None}
    needed = float(matches["ram_used_kb"].max())
    same = matches.loc[matches["cpu_class"].astype(str) == str(device["cpu_class"])]
    evidence_rows = same if not same.empty else matches
    evidence = evidence_rows.iloc[0]
    quality = "measured" if not same.empty else "proxy"
    if quality == "proxy":
        description = f"{algo_id} benchmark on {evidence['cpu_class']} (proxy, not measured on {device['cpu_class']})"
    else:
        description = f"Benchmark measured on {device['cpu_class']}"
    return {"device": device_id, "algo": algo_id, "fits": needed <= usable,
            "ram_needed_kb": needed, "ram_usable_kb": usable,
            "ram_total_kb": int(device["ram_kb"]), "evidence_quality": quality,
            "evidence": description, "source": str(evidence["source"])}

def recommend_migration(algo_id: str, device_id: str) -> dict:
    algorithms = _read("algorithms.csv")
    rows = algorithms.loc[algorithms["algo_id"].astype(str) == algo_id] if not algorithms.empty else pd.DataFrame()
    if rows.empty:
        return {"error": "not_found", "id": algo_id}
    current = rows.iloc[0]
    is_kem = current["type"] in {"key_exchange", "kem"}
    default_replacement = str(current["replaced_by"]) if pd.notna(current["replaced_by"]) else ""
    candidate_pool = ["algo_mlkem512", "algo_mlkem768", "algo_mlkem1024"] if is_kem else [
        "algo_mldsa44", "algo_mldsa65", "algo_mldsa87", "algo_slhdsa_128f"
    ]
    candidates = ([default_replacement] if default_replacement in candidate_pool else [])
    candidates.extend(candidate for candidate in candidate_pool if candidate not in candidates)
    rejected, selected, selected_fit = [], None, None
    for candidate in candidates:
        fit = check_hardware_fit(device_id, candidate)
        if "error" in fit:
            continue
        if fit["fits"] is True:
            selected, selected_fit = candidate, fit
            break
        if fit["fits"] is False:
            rejected.append({"algo": candidate, "reason": f"ram_needed {fit['ram_needed_kb']}KB > usable {fit['ram_usable_kb']}KB"})
        else:
            rejected.append({"algo": candidate, "reason": "no benchmark evidence"})
    if selected is None:
        return {"current": algo_id, "recommended": None, "standard": None, "hybrid": True,
                "strategy": "strategy_defer_and_isolate", "fits": None, "evidence_quality": "none",
                "alternatives_rejected": rejected,
                "why": "No migration candidate fits the available device RAM (R4)"}
    return {"current": algo_id, "recommended": selected,
            "standard": "FIPS 203" if is_kem else "FIPS 204",
            "hybrid": True, "strategy": "strategy_hybrid",
            "fits": selected_fit["fits"], "evidence_quality": selected_fit["evidence_quality"],
            "alternatives_rejected": rejected,
            "why": ("Key exchange is quantum-vulnerable (R1); replaced by ML-KEM (R3); "
                    "fits device RAM (R4); hybrid during transition (R7)" if is_kem else
                    "Signature is quantum-vulnerable (R1); replaced by ML-DSA (R3); "
                    "fits device RAM (R4); hybrid during transition (R7)" )}

def prioritize_assets() -> list[dict]:
    applications = _read("applications.csv")
    if applications.empty:
        return {"error": "no_data", "id": "application"}
    result = []
    for _, app in applications.iterrows():
        sensitivity = int(app["data_sensitivity"])
        shelf = int(app["data_shelf_life_years"])
        internet = str(app["internet_facing"]).lower()
        exposure = 1.2 if internet == "yes" else 1.0
        score = priority_score(sensitivity, shelf, internet)
        result.append({"asset": str(app["app_id"]), "score": score,
                       "tier": priority_tier(score), "hndl_risk": hndl_risk(shelf),
                       "breakdown": {"sensitivity": sensitivity, "shelf_life_years": shelf, "exposure": exposure}})
    return sorted(result, key=lambda item: item["score"], reverse=True)
