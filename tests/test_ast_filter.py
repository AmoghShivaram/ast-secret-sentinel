"""Tests for AST Context Filter and Entropy Scorer."""

from sentinel.ast_filter import classify_finding_context
from sentinel.scorer import score_finding, shannon_entropy


def test_test_file_classified_as_low_confidence():
    res = classify_finding_context("tests/test_auth.py", 10, "API_KEY = 'abc123'")
    assert res.context == "test_file"
    assert res.confidence == "LOW"
    assert res.is_false_positive_likely is True


def test_mock_function_classified_as_mock_fixture():
    code = (
        "def create_mock_credentials():\n"
        "    aws_key = 'AKIAIOSFODNN7EXAMPLE'\n"
        "    return aws_key\n"
    )
    res = classify_finding_context("src/auth.py", 2, code)
    assert res.context == "mock_fixture"
    assert res.confidence == "LOW"
    assert res.is_false_positive_likely is True


def test_docstring_classified_as_docstring():
    code = (
        "def connect():\n"
        '    """Example token: ghp_1234567890abcdef1234567890abcdef1234"""\n'
        "    return True\n"
    )
    res = classify_finding_context("src/client.py", 2, code)
    assert res.context == "docstring"
    assert res.is_false_positive_likely is True


def test_production_code_classified_as_high_confidence():
    code = (
        "def get_client():\n"
        "    secret = 'AKIAIOSFODNN7REALKEY9'\n"
        "    return secret\n"
    )
    res = classify_finding_context("src/client.py", 2, code)
    assert res.context == "production"
    assert res.confidence == "HIGH"
    assert res.is_false_positive_likely is False


def test_scorer_assigns_critical_for_production_aws_key():
    ent = shannon_entropy("AKIAIOSFODNN7REALKEY9")
    assert ent > 3.5
    sc = score_finding("AWS Access Key", "AKIAIOSFODNN7REALKEY9", is_false_positive_likely=False)
    assert sc.risk_score >= 85
    assert sc.severity == "CRITICAL"


def test_scorer_downgrades_likely_false_positive():
    sc = score_finding("AWS Access Key", "AKIAIOSFODNN7EXAMPLE", is_false_positive_likely=True)
    assert sc.risk_score < 40
    assert sc.severity == "LOW"
