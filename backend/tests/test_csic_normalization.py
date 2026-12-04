from ml.data_loader import CSICRequest, csic_to_parsed_entry
from app.core.features.extractor import extract_request_features
from app.core.detection.rules import RuleEngine


def make_request(path, query="", body=""):
    return CSICRequest(
        method="GET",
        path=path,
        query_string=query,
        protocol="HTTP/1.1",
        headers={},
        body=body,
        label=0,
    )


def test_absolute_request_normalized():
    entry = csic_to_parsed_entry(
        make_request("http://localhost:8080/tienda1/index.jsp")
    )
    assert entry.path == "/tienda1/index.jsp"

    features = extract_request_features(entry)
    result = RuleEngine().score_request(features, entry)

    assert "SSRF" not in result.matched_rules
    assert not features["has_attack_pattern"]


def test_relative_path_preserved():
    entry = csic_to_parsed_entry(make_request("/products"))
    assert entry.path == "/products"


def test_empty_absolute_path():
    entry = csic_to_parsed_entry(
        make_request("http://localhost:8080")
    )
    assert entry.path == "/"


def test_query_preserved():
    entry = csic_to_parsed_entry(
        make_request(
            "http://localhost/products",
            "id=123&category=books",
        )
    )
    assert entry.query_string == "id=123&category=books"


def test_body_preserved():
    entry = csic_to_parsed_entry(
        make_request(
            "http://localhost/products",
            "id=123",
            "category=books",
        )
    )
    assert entry.query_string == "id=123&category=books"


def test_ssrf_detection_preserved():
    entry = csic_to_parsed_entry(
        make_request(
            "http://localhost/products",
            "url=http://127.0.0.1/internal",
        )
    )

    features = extract_request_features(entry)
    result = RuleEngine().score_request(features, entry)

    assert "SSRF" in result.matched_rules
    assert features["has_attack_pattern"]
