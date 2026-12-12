from agent.agent import run_agent


def test_algorithm_question_answers_the_named_algorithm():
    result = run_agent("Is RSA-2048 quantum-vulnerable?")
    assert "RSA-2048 is quantum-vulnerable" in result["answer"]
    assert "algo_rsa2048 -> threat_shor" in result["answer"]
    assert "ECDH P-256" not in result["answer"]


def test_application_question_explains_its_graph_paths():
    result = run_agent("Is Smart Meter Telemetry vulnerable? Show its path.")
    assert "2 vulnerability path(s)" in result["answer"]
    assert "ECDH P-256" in result["answer"]
    assert "ECDSA P-256" in result["answer"]
    assert result["tool_calls"][0]["name"] == "get_dependency_path"


def test_hardware_answer_discloses_proxy_benchmark_quality():
    result = run_agent("Does ML-DSA-65 fit the ESP32-S3?")
    assert "77.76 KB needed" in result["answer"]
    assert "proxy" in result["answer"]
    assert "not measured on xtensa-lx7" in result["answer"]


def test_no_kg_mode_discloses_unconfigured_baseline():
    result = run_agent("Is RSA-2048 vulnerable?", use_kg=False)
    assert result["mode"] == "nokg"
    assert "not an independent AI model" in result["answer"]
    assert result["tool_calls"] == []
