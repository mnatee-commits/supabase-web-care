"""Settings in `supabase/config.toml`, read from the file.

Nothing is contacted. The file sets up the local stack, and it is what
`supabase config push` or a linked branch would apply to a hosted project. It
is not a reading of the hosted project: a setting changed in the dashboard does
not show here, and a hosted project may never have had this file pushed to it.
So every finding says "the file says", severities stay low, and the checks that
ask the project itself (`auth_config`, `data_api`) remain the ones to trust.

Two findings (`config_email_not_confirmed`, `config_password_short`) are also
what `supabase init` writes by default. They are reported as information, so
that an untouched file does not read as a fault.

Edge Function settings in the same file (`verify_jwt`) belong to the
`edge_functions` check and are not repeated here.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Iterable, Optional

from .edge_functions import _display
from .model import NOT_RUN, CheckResult, Finding

TITLE = "Settings in supabase/config.toml (what the file would apply)"
SOURCE = "config_file"
# Schemas that hold the platform's own tables. Listing one for the Data API puts those
# tables one grant away from every visitor.
INTERNAL_SCHEMAS = frozenset({
    "auth", "storage", "vault", "realtime", "supabase_functions", "pgsodium", "net", "cron",
    "extensions", "supabase_migrations", "pg_catalog", "information_schema", "pgbouncer",
})
MAX_ROWS = 1000  # what `supabase init` writes


def _table(data: dict, *names: str) -> dict:
    for name in names:
        data = data.get(name) if isinstance(data, dict) else None
    return data if isinstance(data, dict) else {}


def _number(value) -> int:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def _line(text: str, key: str) -> int:
    for number, line in enumerate(text.splitlines(), 1):
        if line.split("=")[0].strip() == key:
            return number
    return 1


def judge(path: Path, text: str, data: dict) -> list[Finding]:
    findings: list[Finding] = []
    shown = _display(path)

    def add(rule: str, severity: str, key: str, message: str) -> None:
        findings.append(Finding(SOURCE, rule, severity, f"{shown}:{_line(text, key)}", message))

    api, auth = _table(data, "api"), _table(data, "auth")
    schemas = [str(name) for name in api.get("schemas") or [] if isinstance(name, str)]
    internal = sorted(set(schemas) & INTERNAL_SCHEMAS)
    if internal:
        add(
            "config_api_internal_schema", "medium", "schemas",
            f"the file lists {', '.join(internal)} among the schemas the Data API serves. Those hold the "
            "platform's own tables (accounts, sessions, stored secrets); keep them off the list and "
            "reach what is needed through a function or a view in a schema of your own",
        )
    rows = api.get("max_rows")
    if isinstance(rows, (int, float)) and not isinstance(rows, bool) and rows > MAX_ROWS:
        add(
            "config_max_rows_high", "low", "max_rows",
            f"the file lets one Data API request return up to {int(rows)} rows (the default is {MAX_ROWS}). "
            "A table that visitors may read can then be copied in a few requests; page through "
            "results in the application instead",
        )
    if auth.get("enable_anonymous_sign_ins") is True:
        add(
            "config_anonymous_signins", "low", "enable_anonymous_sign_ins",
            "the file turns anonymous sign-ins on: a visitor gets a session with the authenticated "
            "role without giving any credential, so every policy written TO authenticated applies to them",
        )
    redirects = [str(entry) for entry in auth.get("additional_redirect_urls") or [] if isinstance(entry, str)]
    loose = [entry for entry in redirects if entry in ("*", "**") or entry.startswith(("http://*", "https://*", "*"))]
    if loose:
        add(
            "config_redirect_wildcard", "low", "additional_redirect_urls",
            f"the file's redirect list accepts any host ({', '.join(loose[:3])}); a sign-in link can "
            "then send its token to a site an attacker controls",
        )
    if _number(auth.get("jwt_expiry")) > 86400:
        add(
            "config_token_long_lived", "low", "jwt_expiry",
            f"the file keeps an access token valid for {_number(auth.get('jwt_expiry')) // 3600} hours",
        )
    email = _table(auth, "email")
    if email.get("enable_signup") is not False and email.get("enable_confirmations") is False:
        add(
            "config_email_not_confirmed", "info", "enable_confirmations",
            "the file lets new accounts sign in without proving the e-mail address is theirs. This is "
            "what `supabase init` writes; make sure the hosted project is set otherwise",
        )
    length = auth.get("minimum_password_length")
    if isinstance(length, (int, float)) and not isinstance(length, bool) and length < 8:
        add(
            "config_password_short", "info", "minimum_password_length",
            f"the file sets the minimum password length to {int(length)}. `supabase init` writes 6; "
            "make sure the hosted project asks for more",
        )
    return findings


def run(repos: Iterable[Path], changed: Optional[set] = None, changed_since: str = "") -> CheckResult:
    result = CheckResult(id="config_file", title=TITLE)
    read: list[str] = []
    paths = [Path(repo) / "supabase" / "config.toml" for repo in repos]
    paths = [path for path in paths if path.is_file()]
    if paths and changed is not None and not ({path.resolve() for path in paths} & changed):
        result.status = NOT_RUN
        result.reason = f"supabase/config.toml has not changed since {changed_since}"
        return result
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as error:
            result.notes.append(f"{_display(path)} could not be read ({type(error).__name__})")
            continue
        read.append(_display(path))
        result.findings += judge(path, text, data)
    if not read:
        result.status = NOT_RUN
        result.reason = "no supabase/config.toml was read under --repo"
        return result
    result.evidence = "read from disk: " + ", ".join(read)
    result.notes.append(
        "This is what the file says, not what the hosted project is set to: a setting changed in the "
        "dashboard does not show here. For the project itself use --via-api with --with-auth-config "
        "and --with-data-api"
    )
    return result.finish()
