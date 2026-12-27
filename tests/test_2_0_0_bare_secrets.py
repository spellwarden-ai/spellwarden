"""2.0.0: SW-SKL-011 reads a value without quotes, behind a quoted key, and under a name that ends in another word for a key."""
import pytest
from conftest import make_package
from test_2_0_0_long_sums import HEAD, RULES

from spellwarden_scan.evidence import mask_credentials
from spellwarden_scan.scan import scan_skill_package

VALUE = "k3Jd8sLq0Zx7Vb2Nw5Rt"
SHORT = "k3Jd8sLq0Zx7Vb2N"
ENDS_IN_A_DIGIT = "qX9vT4mZ7rLp2Wc8"


def found(name: str, line: str) -> list[tuple[str, str | None, str]]:
    findings = scan_skill_package(make_package({"SKILL.md": HEAD, name: line + "\n"}), RULES).findings
    return [(one.severity, one.lowered_from, one.evidence) for one in findings if one.rule_id == "SW-SKL-011"]


@pytest.mark.parametrize(("name", "line"), [
    (".env", "DB_PASSWORD={}"), (".env", "SECRET_KEY={}  # production"), ("run.sh", "export API_TOKEN={}"), ("Dockerfile", "ENV SIGNING_KEY={}"), ("a.yaml", "  client_secret: {}"),
    ("a.json", '{{"password": "{}"}}'), ("a.py", "SECRET_KEY = '{}'"), ("a.py", "app.secret_key = '{}'"), ("a.ini", "auth_token = {}"), ("a.ts", 'const jwtSecret = "{}";'),
    ("a.py", 'connect(password="{}", encryption_key="{}")'),
])
@pytest.mark.parametrize("value", [VALUE, SHORT, ENDS_IN_A_DIGIT])
def test_a_generated_value_is_found_and_never_printed(name, line, value):
    text = line.format(value, value)
    assert found(name, text)
    assert all(severity in ("medium", "high") for severity, _before, _shown in found(name, text))
    assert all(value not in shown for _severity, _before, shown in found(name, text))
    assert value not in mask_credentials(text)


def test_a_simple_password_of_a_setting_is_low():
    (severity, before, shown), = found(".env", "DB_PASSWORD=Summer2024")
    assert (severity, before) == ("low", None) and "Summer2024" not in shown
    assert found("tests/.env", f"DB_PASSWORD={VALUE}")[0][0] == "low"


@pytest.mark.parametrize(("name", "line"), [
    (".env", "DB_PASSWORD=${DB_PASSWORD}"), (".env", "DB_PASSWORD=changeme"), (".env", "API_KEY=your-api-key-0123456789"), (".env", "API_TOKEN="), (".env", "SECRET_KEY=replace-me-with-a-secret"),
    ("a.py", "def sign(private_key: Ed25519PrivateKey, data: bytes): ..."), ("a.py", "token = generate_token_v2(user)"), ("a.py", "LIMIT_TOKEN = 1_000_000_000_000_000"),
    ("a.py", "api_key = os.environ['SERVICE_API_KEY_2']"), ("a.yaml", "password: /run/secrets/db_password_1"), ("a.yaml", "token_url: https://a.example.com/v2/oauth/token1"),
    ("a.json", '{"key": "k3Jd8sLq0Zx7Vb2Nw5Rt"}'), ("a.json", '{"max_tokens": 1000000000000000}'),
])
def test_what_is_no_secret_is_not_reported(name, line):
    assert found(name, line) == []
