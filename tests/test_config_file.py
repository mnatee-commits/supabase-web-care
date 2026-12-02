import json

from webcare import config_file
from webcare.cli import main

STOCK = """
[api]
enabled = true
schemas = ["public", "graphql_public"]
max_rows = 1000

[auth]
site_url = "http://127.0.0.1:3000"
additional_redirect_urls = ["https://127.0.0.1:3000"]
jwt_expiry = 3600
enable_anonymous_sign_ins = false
minimum_password_length = 6

[auth.email]
enable_signup = true
enable_confirmations = false
"""

LOOSE = """
[api]
schemas = ["public", "auth", "vault"]
max_rows = 100000

[auth]
additional_redirect_urls = ["https://app.example.com/cb", "https://*.vercel.app/**"]
jwt_expiry = 604800
enable_anonymous_sign_ins = true
minimum_password_length = 12

[auth.email]
enable_confirmations = true

[functions.hook]
verify_jwt = false
"""


def write(tmp_path, text):
    folder = tmp_path / "supabase"
    folder.mkdir()
    (folder / "config.toml").write_text(text)
    return tmp_path


def found(result):
    return {(f.rule, f.severity) for f in result.findings}


def test_the_file_supabase_init_writes_gives_information_only(tmp_path):
    result = config_file.run([write(tmp_path, STOCK)])
    assert found(result) == {("config_email_not_confirmed", "info"), ("config_password_short", "info")}
    assert any("not what the hosted project is set to" in note for note in result.notes)


def test_loose_settings_are_reported_with_their_line(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = config_file.run([write(tmp_path, LOOSE)])
    assert found(result) == {
        ("config_api_internal_schema", "medium"), ("config_max_rows_high", "low"),
        ("config_anonymous_signins", "low"), ("config_redirect_wildcard", "low"),
        ("config_token_long_lived", "low"),
    }
    places = {f.rule: f.location for f in result.findings}
    assert places["config_api_internal_schema"] == "supabase/config.toml:3"
    assert places["config_anonymous_signins"] == "supabase/config.toml:9"
    schema = next(f for f in result.findings if f.rule == "config_api_internal_schema")
    assert "auth, vault" in schema.message
    # verify_jwt belongs to the edge_functions check and is not repeated here
    assert not any("verify_jwt" in f.message for f in result.findings)


def test_no_file_an_unreadable_file_and_an_unchanged_file(tmp_path):
    assert config_file.run([tmp_path]).status == "NOT_RUN"
    repo = write(tmp_path, "this is [not toml")
    broken = config_file.run([repo])
    assert broken.status == "NOT_RUN" and any("could not be read" in note for note in broken.notes)
    (repo / "supabase" / "config.toml").write_text(LOOSE)
    unchanged = config_file.run([repo], changed=set(), changed_since="main")
    assert unchanged.status == "NOT_RUN" and "has not changed since main" in unchanged.reason
    changed = config_file.run([repo], changed={(repo / "supabase" / "config.toml").resolve()}, changed_since="main")
    assert changed.status == "FINDINGS"


def test_check_command_reports_the_file_and_contacts_nothing(tmp_path, monkeypatch):
    repo = write(tmp_path, LOOSE)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    out = tmp_path / "out"
    main(["check", "--repo", str(repo), "--out-dir", str(out), "--focus", "config", "--fail-on", "never", "--sarif"])
    report = json.loads((out / "report.json").read_text())
    row = next(check for check in report["checks"] if check["id"] == "config_file")
    assert row["status"] == "FINDINGS" and len(row["findings"]) == 5
    sarif = json.loads((out / "report.sarif").read_text())
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]}
    assert uris == {"supabase/config.toml"}
