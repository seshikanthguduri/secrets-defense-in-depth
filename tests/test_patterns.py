"""Detector tests. All 'secrets' here are obviously fake example values."""

from defense_in_depth.patterns import scan_text

FAKE_AWS_KEY = "AKIAEXAMPLE123456789"  # AKIA + 16 chars, clearly an example
FAKE_API_KEY = "sk-live-9f27c1d4e8b04a63"


def test_detects_aws_access_key():
    findings = scan_text(f'aws_key = "{FAKE_AWS_KEY}"', path="config.py")
    assert [f.detector for f in findings] == ["aws-access-key-id"]
    assert findings[0].path == "config.py"
    assert findings[0].line_number == 1


def test_detects_private_key_header():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIfake\n-----END RSA PRIVATE KEY-----"
    findings = scan_text(text, path="id.pem")
    assert [f.detector for f in findings] == ["private-key"]


def test_detects_generic_secret_assignment():
    findings = scan_text(f'api_key = "{FAKE_API_KEY}"', path="app.py")
    assert [f.detector for f in findings] == ["generic-secret-assignment"]


def test_placeholder_assignment_is_not_flagged():
    assert scan_text('password = "changeme"', path="app.py") == []
    assert scan_text('token = "${TOKEN_FROM_ENV}"', path="app.py") == []


def test_clean_text_has_no_findings():
    assert scan_text("def add(a, b):\n    return a + b\n", path="math.py") == []


def test_findings_never_carry_the_full_secret():
    findings = scan_text(f'aws_key = "{FAKE_AWS_KEY}"', path="config.py")
    assert findings[0].redacted == "AKIA…"
    assert FAKE_AWS_KEY not in repr(findings[0])


def test_line_numbers_are_reported():
    text = "clean line\nanother clean line\n" + f'key = "{FAKE_AWS_KEY}"'
    findings = scan_text(text, path="multi.py")
    assert findings[0].line_number == 3
