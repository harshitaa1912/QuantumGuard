import tempfile
from pathlib import Path
import pandas as pd
import kg.queries as queries

DEVICES = """device_id,name,ram_kb,flash_kb,cpu_class,criticality
dev_esp32s3_01,ESP32-S3 Sensor Node,512,8192,xtensa-lx7,high
dev_gateway_01,Edge Gateway,4194304,32768,arm-a72,critical
"""
APPLICATIONS = """app_id,name,runs_on_device,data_sensitivity,data_shelf_life_years,internet_facing
app_smartmeter,Smart Meter Telemetry,dev_esp32s3_01,4,15,yes
app_payments,Payment Service,dev_gateway_01,5,10,yes
"""
PROTOCOLS = """protocol_id,name,version
proto_tls13_ecdhe_ecdsa,TLS 1.3 (ECDHE-ECDSA),1.3
"""
ALGORITHMS = """algo_id,name,type,family,quantum_status,replaced_by,standard,parent_class,primitive,nist_quantum_level,parameter_set
algo_ecdh_p256,ECDH P-256,key_exchange,ecc,vulnerable,algo_mlkem768,,AsymmetricAlgorithm,key-agree,0,P-256
algo_ecdsa_p256,ECDSA P-256,signature,ecc,vulnerable,algo_mldsa65,,DigitalSignature,signature,0,P-256
algo_mlkem512,ML-KEM-512,kem,lattice,safe,,std_fips203,AsymmetricAlgorithm,kem,1,512
algo_mlkem768,ML-KEM-768,kem,lattice,safe,,std_fips203,AsymmetricAlgorithm,kem,3,768
algo_mlkem1024,ML-KEM-1024,kem,lattice,safe,,std_fips203,AsymmetricAlgorithm,kem,5,1024
algo_mldsa44,ML-DSA-44,signature,lattice,safe,,std_fips204,DigitalSignature,signature,2,44
algo_mldsa65,ML-DSA-65,signature,lattice,safe,,std_fips204,DigitalSignature,signature,3,65
algo_mldsa87,ML-DSA-87,signature,lattice,safe,,std_fips204,DigitalSignature,signature,5,87
"""
EDGES = """source_id,relation,target_id,source_doc
dev_esp32s3_01,usesProtocol,proto_tls13_ecdhe_ecdsa,synthetic
dev_gateway_01,usesProtocol,proto_tls13_ecdhe_ecdsa,synthetic
proto_tls13_ecdhe_ecdsa,implementsAlgorithm,algo_ecdh_p256,synthetic
proto_tls13_ecdhe_ecdsa,implementsAlgorithm,algo_ecdsa_p256,synthetic
"""
BENCHMARKS = """algo_id,cpu_class,operation,ram_used_kb,time_ms,source
algo_mlkem768,cortex-m4,encaps,20.0,15.0,https://example.org/test-fixture
algo_mldsa65,cortex-m4,sign,40.0,60.0,https://example.org/test-fixture
algo_mldsa65,arm-a72,sign,40.0,1.0,https://example.org/test-fixture
"""

def setup() -> tempfile.TemporaryDirectory:
    temp = tempfile.TemporaryDirectory()
    directory = Path(temp.name)
    for name, content in {"devices.csv":DEVICES,"applications.csv":APPLICATIONS,"protocols.csv":PROTOCOLS,
                          "algorithms.csv":ALGORITHMS,"edges.csv":EDGES,"benchmarks.csv":BENCHMARKS}.items():
        (directory / name).write_text(content, encoding="utf-8")
    queries.DATA_DIR = directory
    return temp

def test_golden_queries():
    temp = setup()
    try:
        dependency = queries.get_dependency_path("app_smartmeter")
        assert dependency["vulnerable"] is True
        assert len(dependency["paths"]) == 2
        assert queries.get_vulnerable_assets()
        fit = queries.check_hardware_fit("dev_esp32s3_01", "algo_mldsa65")
        assert fit["fits"] is True
        assert fit["ram_needed_kb"] == 40.0
        assert fit["ram_usable_kb"] == 256.0
        assert fit["evidence_quality"] == "proxy"
        none = queries.check_hardware_fit("dev_esp32s3_01", "algo_mlkem512")
        if "error" not in none:
            assert none["evidence_quality"] == "measured" or none["evidence_quality"] == "none"
        migration = queries.recommend_migration("algo_ecdh_p256", "dev_esp32s3_01")
        assert migration["recommended"] == "algo_mlkem768"
        priorities = queries.prioritize_assets()
        assert priorities[0]["asset"] == "app_smartmeter"
        assert priorities[0]["score"] == 72.0
        assert queries.get_dependency_path("app_xyz") == {"error":"not_found","id":"app_xyz"}
    finally:
        temp.cleanup()
