import shutil
from pathlib import Path

from data.validate_csv import validate_csv_directory


ROOT = Path(__file__).resolve().parents[1]


def test_current_processed_data_passes_full_validation():
    assert validate_csv_directory(ROOT / "data" / "processed", require_canonical=True) == []


def test_stub_data_allows_documented_placeholder_benchmarks():
    assert validate_csv_directory(ROOT / "data" / "stub", require_canonical=True) == []


def test_validation_rejects_algorithm_status_level_conflict(tmp_path):
    incoming = tmp_path / "incoming"
    shutil.copytree(ROOT / "data" / "processed", incoming)
    algorithms_path = incoming / "algorithms.csv"
    contents = algorithms_path.read_text(encoding="utf-8")
    contents = contents.replace(
        "algo_ecdh_p256,ECDH P-256,key_exchange,ecc,vulnerable,algo_mlkem768,,AsymmetricAlgorithm,key-agree,0,P-256",
        "algo_ecdh_p256,ECDH P-256,key_exchange,ecc,vulnerable,algo_mlkem768,,AsymmetricAlgorithm,key-agree,3,P-256",
    )
    algorithms_path.write_text(contents, encoding="utf-8")

    errors = validate_csv_directory(incoming, require_canonical=True)
    assert any("R1b mismatch" in error for error in errors)
