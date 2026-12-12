def list_entities(entity_type: str) -> list[dict]:
    entities = {
        "device": [{"id": "dev_esp32s3_01", "name": "ESP32-S3 Sensor Node"},
                   {"id": "dev_gateway_01", "name": "Edge Gateway"}],
        "application": [{"id": "app_smartmeter", "name": "Smart Meter Telemetry"},
                        {"id": "app_payments", "name": "Payment Service"}],
        "protocol": [{"id": "proto_tls13_ecdhe_ecdsa", "name": "TLS 1.3 (ECDHE-ECDSA)"}],
        "algorithm": [{"id": "algo_ecdh_p256", "name": "ECDH P-256"},
                      {"id": "algo_ecdsa_p256", "name": "ECDSA P-256"},
                      {"id": "algo_mlkem768", "name": "ML-KEM-768"}],
    }
    if entity_type not in entities:
        return {"error": "bad_input", "id": entity_type}
    return entities[entity_type]

def get_vulnerable_assets() -> list[dict]:
    return [
        {"asset": "app_smartmeter", "algo": "algo_ecdh_p256",
         "path": ["app_smartmeter", "dev_esp32s3_01", "proto_tls13_ecdhe_ecdsa", "algo_ecdh_p256", "threat_shor"]},
        {"asset": "app_smartmeter", "algo": "algo_ecdsa_p256",
         "path": ["app_smartmeter", "dev_esp32s3_01", "proto_tls13_ecdhe_ecdsa", "algo_ecdsa_p256", "threat_shor"]},
        {"asset": "app_payments", "algo": "algo_ecdh_p256",
         "path": ["app_payments", "dev_gateway_01", "proto_tls13_ecdhe_ecdsa", "algo_ecdh_p256", "threat_shor"]},
        {"asset": "app_payments", "algo": "algo_ecdsa_p256",
         "path": ["app_payments", "dev_gateway_01", "proto_tls13_ecdhe_ecdsa", "algo_ecdsa_p256", "threat_shor"]},
    ]

def get_dependency_path(app_id: str) -> dict:
    if app_id == "app_smartmeter":
        return {"app": app_id, "vulnerable": True,
                "paths": [["app_smartmeter","dev_esp32s3_01","proto_tls13_ecdhe_ecdsa","algo_ecdh_p256","threat_shor"],
                          ["app_smartmeter","dev_esp32s3_01","proto_tls13_ecdhe_ecdsa","algo_ecdsa_p256","threat_shor"]],
                "reason": "Application inherits quantum vulnerability via protocol configuration (rule R2)"}
    if app_id == "app_payments":
        return {"app": app_id, "vulnerable": True,
                "paths": [["app_payments","dev_gateway_01","proto_tls13_ecdhe_ecdsa","algo_ecdh_p256","threat_shor"],
                          ["app_payments","dev_gateway_01","proto_tls13_ecdhe_ecdsa","algo_ecdsa_p256","threat_shor"]],
                "reason": "Application inherits quantum vulnerability via protocol configuration (rule R2)"}
    return {"error": "not_found", "id": app_id}

def check_hardware_fit(device_id: str, algo_id: str) -> dict:
    if device_id == "dev_esp32s3_01" and algo_id == "algo_mldsa65":
        return {"device": device_id, "algo": algo_id, "fits": True,
                "ram_needed_kb": 40.0, "ram_usable_kb": 256.0, "ram_total_kb": 512,
                "evidence_quality": "proxy",
                "evidence": "pqm4 benchmark on cortex-m4 (proxy, not measured on xtensa-lx7)",
                "source": "https://github.com/mupq/pqm4/blob/master/benchmarks.md"}
    if device_id == "dev_esp32s3_01" and algo_id == "algo_mlkem512":
        return {"device": device_id, "algo": algo_id, "fits": None,
                "ram_needed_kb": None, "ram_usable_kb": 256.0, "ram_total_kb": 512,
                "evidence_quality": "none", "evidence": "No benchmark available", "source": None}
    return {"error": "not_found", "id": f"{device_id},{algo_id}"}

def recommend_migration(algo_id: str, device_id: str) -> dict:
    if algo_id in {"algo_ecdh_p256", "algo_x25519", "algo_dh2048"}:
        return {"current": algo_id, "recommended": "algo_mlkem768", "standard": "FIPS 203",
                "hybrid": True, "strategy": "strategy_hybrid", "fits": True,
                "evidence_quality": "proxy", "alternatives_rejected": [],
                "why": "Key exchange is quantum-vulnerable (R1); replaced by ML-KEM (R3); fits device RAM (R4); hybrid during transition (R7)"}
    if algo_id in {"algo_ecdsa_p256", "algo_ed25519", "algo_rsa2048"}:
        return {"current": algo_id, "recommended": "algo_mldsa65", "standard": "FIPS 204",
                "hybrid": True, "strategy": "strategy_hybrid", "fits": True,
                "evidence_quality": "proxy", "alternatives_rejected": [],
                "why": "Signature is quantum-vulnerable (R1); replaced by ML-DSA (R3); fits device RAM (R4); hybrid during transition (R7)"}
    return {"error": "not_found", "id": algo_id}

def prioritize_assets() -> list[dict]:
    return [
        {"asset": "app_smartmeter", "score": 72.0, "tier": "critical", "hndl_risk": True,
         "breakdown": {"sensitivity": 4, "shelf_life_years": 15, "exposure": 1.2}},
        {"asset": "app_payments", "score": 60.0, "tier": "critical", "hndl_risk": True,
         "breakdown": {"sensitivity": 5, "shelf_life_years": 10, "exposure": 1.2}},
    ]
