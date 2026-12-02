"""Edge Functions, read from files: who may call each one, and with what rights.

Reads `supabase/config.toml` and the code under `supabase/functions/<name>/`.
Nothing is contacted and no function is run.

What files cannot show: a function deployed with `--no-verify-jwt`, or switched
in the dashboard, looks the same on disk as one that checks the JWT. The check
says so in its notes, and a function with no entry in config.toml is judged as
if the platform checks the JWT, which is the default.

The findings are signs, not proof. "No caller check found" means none of the
usual calls was seen in the function's own files; a check hidden in an imported
package would be missed, so read the function before changing it.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .model import ERROR, NOT_RUN, CheckResult, Finding

TITLE = "Edge Functions from files (who may call them, and with what rights)"
SOURCE = "edge_functions"
CODE_SUFFIXES = (".ts", ".tsx", ".js", ".mjs", ".jsx")
MAX_FILE_BYTES = 1_000_000

# A string is kept as it is, so that "https://..." is not taken for a comment.
_STRING_OR_COMMENT = re.compile(
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`|//[^\n]*|/\*.*?\*/', re.DOTALL
)
_SERVICE_ROLE = re.compile(r"SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE_KEY|SUPABASE_SECRET_KEY|\bsb_secret_", re.IGNORECASE)
# Calls that settle who the caller is, or that a shared secret or signature is right.
_VERIFIES_CALLER = re.compile(
    r"\.auth\s*\.\s*getUser\s*\(|\.auth\s*\.\s*getClaims\s*\(|/auth/v1/user\b|\bjwtVerify\s*\(|"
    r"\bverify\s*\([^)\n]*(?:token|jwt|sign|secret|key|bearer|auth)|\btimingSafeEqual\s*\(|\bconstructEvent(?:Async)?\s*\(|\bverifyWebhook\w*\s*\(|"
    r"\bcrypto\s*\.\s*subtle\s*\.\s*verify\s*\(",
)
_READS_CREDENTIAL = re.compile(
    r"headers\s*\.\s*get\s*\(\s*[\"'`](?:authorization|apikey|x-[a-z0-9-]*(?:secret|signature|token|key))[\"'`]",
    re.IGNORECASE,
)
_CORS_ANY = re.compile(r"Access-Control-Allow-Origin[\"'`]?\s*[:,]\s*[\"'`]\*[\"'`]", re.IGNORECASE)
_SHARED_IMPORT = re.compile(r"[\"'`](\.\.?/[^\"'`\n]*)[\"'`]")

# Signs in the code itself, apart from who may call the function.
_CREDENTIAL_HEADER = r"[\"'`](?:authorization|apikey|cookie|x-[a-z0-9-]*(?:secret|signature|token|key))[\"'`]"
_HEADER_GET = r"headers\s*\.\s*get\s*\(\s*" + _CREDENTIAL_HEADER + r"\s*\)"
_NOTHING = r"(?:null\b|undefined\b|\"\"|''|``)"
_HEADER_VARIABLE = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*?" + _HEADER_GET, re.IGNORECASE)
_HEADER_COMPARED = re.compile(
    _HEADER_GET + r"\s*[!=]==?\s*(?!" + _NOTHING + r")[\w(`\"']|[\w)`\"']\s*[!=]==?\s*[\w$.]*" + _HEADER_GET,
    re.IGNORECASE,
)
_TIMING_SAFE = re.compile(r"\btimingSafeEqual\s*\(|\bcrypto\s*\.\s*subtle\s*\.\s*verify\s*\(")
_CONSOLE = re.compile(r"\bconsole\s*\.\s*(?:log|info|debug|warn|error)\s*\(([^;\n]{0,300})")
_LOGS_SECRET = re.compile(
    r"\bheaders\s*(?:[,)\]}]|$|\.\s*entries\s*\()|" + _HEADER_GET
    + r"|\benv\s*\.\s*get\s*\(\s*[\"'`][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)[\"'`]",
    re.IGNORECASE,
)
_BODY_NAMES = re.compile(
    r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?[\w$.]+\s*\.\s*(?:json|formData)\s*\(\s*\)"
)
_BODY_OBJECT = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?[\w$.]+\s*\.\s*(?:json|formData)\s*\(\s*\)"
)
_QUERY_NAME = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*?searchParams\s*\.\s*get\s*\("
)
_HOST_CHECK = re.compile(r"\.\s*(?:hostname|host|origin)\b(?!\s*=[^=])")
_STACK_RETURNED = re.compile(r"(?:new\s+Response|Response\s*\.\s*json)\s*\([^;]{0,300}?\.\s*stack\b")
_SQL_FROM_TEXT = re.compile(r"\.\s*unsafe\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"'\n]*[\"']\s*\+)")
_FILTER_FROM_TEXT = re.compile(r"\.\s*or\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"'\n]*[\"']\s*\+)")
_CORS_CREDENTIALS = re.compile(r"Access-Control-Allow-Credentials[\"'`]?\s*[:,]\s*[\"'`]?true", re.IGNORECASE)
_ORIGIN_VARIABLE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*?headers\s*\.\s*get\s*\(\s*[\"'`]origin[\"'`]", re.IGNORECASE
)


def _without_comments(text: str) -> str:
    """The text with comments blanked out, keeping every offset and line break."""
    def blank(match: re.Match) -> str:
        found = match.group(0)
        if found[0] in "\"'`":
            return found
        return "".join(ch if ch == "\n" else " " for ch in found)

    return _STRING_OR_COMMENT.sub(blank, text)


def _display(path: Path) -> str:
    """Path from the current directory when it lies under it, so reports and SARIF can point at it."""
    try:
        text = Path(os.path.relpath(path.resolve(), Path.cwd().resolve())).as_posix()
    except ValueError:
        return path.as_posix()
    return path.as_posix() if text.startswith("../") or text == ".." else text


@dataclass
class EdgeFunction:
    name: str
    directory: Path
    files: list[Path] = field(default_factory=list)  # its own code, then local files it imports
    own: int = 0  # how many of `files` are its own
    verify_jwt: Optional[bool] = None  # None: not stated in config.toml


def _config_settings(config: Path) -> dict[str, bool]:
    """verify_jwt per function from a supabase/config.toml."""
    data = tomllib.loads(config.read_text(encoding="utf-8"))
    functions = data.get("functions", {})
    settings = {}
    if isinstance(functions, dict):
        for name, entry in functions.items():
            if isinstance(entry, dict) and isinstance(entry.get("verify_jwt"), bool):
                settings[name] = entry["verify_jwt"]
    return settings


def _code_files(directory: Path) -> list[Path]:
    found = []
    for path in sorted(directory.rglob("*")):
        if path.is_file() and path.suffix in CODE_SUFFIXES and "node_modules" not in path.parts:
            found.append(path)
    return found


def _read(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _with_local_imports(files: list[Path], root: Path) -> list[Path]:
    """The files, plus files they import by a relative path (such as ../_shared/cors.ts)."""
    seen = list(files)
    queue = list(files)
    while queue:
        current = queue.pop()
        for target in _SHARED_IMPORT.findall(_without_comments(_read(current))):
            candidate = (current.parent / target).resolve()
            options = [candidate] + [candidate.with_suffix(suffix) for suffix in CODE_SUFFIXES if not candidate.suffix]
            for option in options:
                inside = root.resolve() in option.parents
                if inside and option.is_file() and option.suffix in CODE_SUFFIXES and option not in seen:
                    seen.append(option)
                    queue.append(option)
    return seen


def discover(repos: Iterable[Path], extra_dirs: Iterable[Path] = ()) -> tuple[list[EdgeFunction], list[Path], list[str]]:
    """Functions found, the config files read, and notes about what could not be read."""
    functions: list[EdgeFunction] = []
    configs: list[Path] = []
    notes: list[str] = []
    roots: list[tuple[Path, dict[str, bool]]] = []
    merged: dict[str, bool] = {}  # every config.toml read, for folders named with --functions-dir
    for repo in repos:
        config = repo / "supabase" / "config.toml"
        settings: dict[str, bool] = {}
        if config.is_file():
            try:
                settings = _config_settings(config)
                configs.append(config)
                merged.update(settings)
            except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as error:
                notes.append(f"{_display(config)} could not be read ({type(error).__name__}); verify_jwt is not known")
        folder = repo / "supabase" / "functions"
        if folder.is_dir():
            roots.append((folder, settings))
    known = {root.resolve() for root, _ in roots}
    for folder in extra_dirs:
        if folder.resolve() not in known:
            roots.append((folder, merged))
    for folder, settings in roots:
        for directory in sorted(p for p in folder.iterdir() if p.is_dir()):
            # Names that start with "_" (such as _shared) hold helpers, not functions.
            if directory.name.startswith(("_", ".")) or directory.name == "node_modules":
                continue
            own = _code_files(directory)
            if not own:
                continue
            functions.append(EdgeFunction(
                name=directory.name, directory=directory,
                files=_with_local_imports(own, folder), own=len(own), verify_jwt=settings.get(directory.name),
            ))
    return functions, configs, notes


def _first(pattern: "re.Pattern[str]", texts: list[tuple[Path, str]]) -> Optional[tuple[Path, int]]:
    for path, text in texts:
        match = pattern.search(text)
        if match:
            return path, text.count("\n", 0, match.start()) + 1
    return None


_IMPORT = re.compile(
    r"import\s+(?:type\s+)?(?P<names>[^;'\"`]*?)\s+from\s*[\"'`](?P<path>\.\.?/[^\"'`\n]*)[\"'`]", re.DOTALL
)


def _imported_names(own_text: str, imported: Path, importer: Path) -> list[tuple[str, str]]:
    """What the importer takes from `imported`: (the name it calls, the name the file exports)."""
    names: list[tuple[str, str]] = []
    for match in _IMPORT.finditer(own_text):
        target = (importer.parent / match.group("path")).resolve()
        if imported.resolve() not in (target, *(target.with_suffix(suffix) for suffix in CODE_SUFFIXES)):
            continue
        for part in re.split(r"[{},]", match.group("names")):
            part = part.strip()
            if not part or part == "*":
                continue
            words = part.replace("* as ", "").split()
            names.append((words[-1], words[0]))  # "a as b": called as b, defined as a
    return names


_TOP_LEVEL = re.compile(r"^(?:export\s|(?:async\s+)?function\s|const\s|let\s|var\s|class\s)", re.MULTILINE)


def _block(text: str, name: str, exported: bool) -> str:
    """The top-level block that defines `name`: up to the next top-level declaration."""
    match = re.search(
        r"^" + (r"export\s+(?:default\s+)?" if exported else r"")
        + r"(?:async\s+)?(?:function\s*\*?|const|let|var|class)\s+" + re.escape(name) + r"\b",
        text, re.MULTILINE,
    )
    if not match:
        return ""
    following = _TOP_LEVEL.search(text, match.end())
    return text[match.start(): following.start() if following else len(text)]


def _definition(text: str, name: str) -> str:
    """What an exported `name` in a helper file does: its own block, and the blocks of the
    functions of the same file that it calls (one step, so a requireUser() that leaves the
    work to a local getUserFromRequest() is still seen as a check)."""
    block = _block(text, name, exported=True)
    if not block:
        return ""
    called = set(re.findall(r"(?<![\w.$])([A-Za-z_$][\w$]*)\s*\(", block)) - {name}
    return block + "".join(_block(text, other, exported=False) or _block(text, other, exported=True) for other in sorted(called))


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _used(name: str) -> "re.Pattern[str]":
    """`name` passed on as a value: not `!name`, not `name.length`, not `typeof name`."""
    return re.compile(r"(?<![\w$.!])(?<!typeof )" + re.escape(name) + r"(?![\w$])(?!\s*[.?(\[])")


def _compared(name: str, text: str) -> Optional["re.Match[str]"]:
    """`name` set against another value with == or ===; a test for null or "" is not that."""
    after = re.compile(r"(?<![\w$.])" + re.escape(name) + r"\s*[!=]==?\s*(?!" + _NOTHING + r")[\w(`\"']")
    before = re.compile(r"([\w$.]+|[)`\"'}])\s*[!=]==?\s*" + re.escape(name) + r"(?![\w$])")
    found = after.search(text)
    if found:
        return found
    for found in before.finditer(text):
        if found.group(1) not in ("null", "undefined"):
            return found
    return None


def code_signs(texts: list[tuple[Path, str]]) -> list[tuple[str, str, Path, int, str]]:
    """Signs read from the code of one function: (rule, severity, file, line, what was seen).

    Each is a pattern on the page, never a traced flow. A value that is checked three
    lines earlier in a way these patterns do not know still shows up here."""
    signs: list[tuple[str, str, Path, int, str]] = []
    for path, text in texts:
        def add(rule: str, severity: str, offset: int, seen: str) -> None:
            if not any(sign[0] == rule for sign in signs):  # one of each kind per function
                signs.append((rule, severity, path, _line_of(text, offset), seen))

        # A secret from the request compared with ===: the comparison stops at the first
        # character that differs, and nothing ties the secret to this one request.
        if not _TIMING_SAFE.search(text):
            match = _HEADER_COMPARED.search(text)
            if not match:
                for name in _HEADER_VARIABLE.findall(text):
                    match = _compared(name, text)
                    if match:
                        break
            if match:
                add("edge_secret_plain_compare", "low", match.start(),
                    "compares a secret from the request with == or ===")

        secrets_held = set(_HEADER_VARIABLE.findall(text))
        for call in _CONSOLE.finditer(text):
            inside = call.group(1)
            if _LOGS_SECRET.search(inside) or any(_used(name).search(inside) for name in secrets_held):
                add("edge_logs_request_secret", "low", call.start(),
                    "writes request headers, a credential from the request or a secret to the log")
                break

        from_request: set[str] = set(_QUERY_NAME.findall(text))
        for group in _BODY_NAMES.findall(text):
            for part in group.split(","):
                part = part.split("=")[0].strip().lstrip(".")
                if part:
                    from_request.add(part.split(":")[-1].strip())
        objects = set(_BODY_OBJECT.findall(text))
        if (from_request or objects) and not _HOST_CHECK.search(text):
            for call in re.finditer(r"(?<![\w$.])fetch\s*\(\s*([A-Za-z_$][\w$]*)\s*(\.\s*[\w$]+)?\s*[,)]", text):
                name, member = call.group(1), call.group(2)
                if (not member and name in from_request) or (member and name in objects):
                    add("edge_fetch_request_url", "medium", call.start(),
                        "fetches an address taken from the request, and no check of its host was found")
                    break

        match = _STACK_RETURNED.search(text)
        if match:
            add("edge_error_stack_returned", "low", match.start(), "sends an error's stack trace back to the caller")
        match = _SQL_FROM_TEXT.search(text)
        if match:
            add("edge_sql_built_from_text", "medium", match.start(),
                "builds an SQL statement by joining text and runs it with unsafe()")
        match = _FILTER_FROM_TEXT.search(text)
        if match:
            add("edge_filter_built_from_text", "low", match.start(),
                "builds an .or() filter by joining text")
        credentials = _CORS_CREDENTIALS.search(text)
        if credentials:
            for name in _ORIGIN_VARIABLE.findall(text):
                reflected = re.search(
                    r"Access-Control-Allow-Origin[\"'`]?\s*[:,]\s*" + re.escape(name) + r"(?![\w$])", text, re.IGNORECASE)
                listed = re.search(r"\.\s*(?:has|includes|indexOf)\s*\(\s*" + re.escape(name) + r"\s*\)", text)
                if reflected and not listed:
                    add("edge_cors_reflects_origin", "low", reflected.start(),
                        "sends back whatever Origin the browser names, with credentials allowed")
                    break
    return signs


_SIGN_ADVICE = {
    "edge_secret_plain_compare": (
        "A plain comparison stops at the first character that differs, and a fixed secret can be replayed "
        "by anyone who sees one request. Compare with timingSafeEqual, or sign the body (HMAC) with a timestamp"
    ),
    "edge_logs_request_secret": (
        "Everyone who can read the function's logs, and every log drain, then holds it. Log that a "
        "credential was present, never its value"
    ),
    "edge_fetch_request_url": (
        "A caller can then make the function request any address, with the function's network position and "
        "name. Allow only the hosts that are meant, require https and refuse redirects"
    ),
    "edge_error_stack_returned": (
        "It shows file paths and the shape of the code to whoever caused the error. Log it, and answer "
        "with a short message and a request id"
    ),
    "edge_sql_built_from_text": (
        "If any joined part comes from the request this is SQL injection, with whatever rights the "
        "connection has. Use the tagged template or bound parameters"
    ),
    "edge_filter_built_from_text": (
        "A value holding a comma or a bracket can then add conditions of its own. Use .eq(), .in() and "
        "the like for values from the request, or strip the filter syntax first"
    ),
    "edge_cors_reflects_origin": (
        "Any website can then read the answers with the visitor's cookies. Answer only origins on a list"
    ),
}


def judge(function: EdgeFunction) -> list[Finding]:
    texts = [(path, _without_comments(_read(path))) for path in function.files]
    own_count = function.own or len(texts)
    own, helpers = texts[:own_count], texts[own_count:]
    entry = function.files[0] if function.files else function.directory
    service = _first(_SERVICE_ROLE, texts)
    reads = _first(_READS_CREDENTIAL, own)
    cors = _first(_CORS_ANY, texts)
    # A caller check in a helper file counts only when the function calls something it
    # imports from that file whose own definition holds the check: a requireUser() that
    # sits next to the corsHeaders it imports, and is never called, checks nobody.
    verifies = _first(_VERIFIES_CALLER, own)
    for helper_path, helper_text in helpers:
        for own_path, own_text in own:
            for name, exported in _imported_names(own_text, helper_path, own_path):
                # a use that is not the import line itself: name(...) or name.method(...)
                uses = [m for m in re.finditer(r"(?<![\w.$])" + re.escape(name) + r"\s*[(.]", own_text)]
                if not uses:
                    continue
                block = _definition(helper_text, exported)
                spot = (own_path, own_text.count("\n", 0, uses[0].start()) + 1)
                if verifies is None and _VERIFIES_CALLER.search(block):
                    verifies = spot
                if reads is None and _READS_CREDENTIAL.search(block):
                    reads = spot
    findings: list[Finding] = []

    def at(spot: Optional[tuple[Path, int]]) -> str:
        # Always inside the function's own folder, so two functions that share a helper file
        # never share a location (a baseline entry for one must not cover the other).
        if spot and function.directory.resolve() in spot[0].resolve().parents:
            return f"{_display(spot[0])}:{spot[1]}"
        if spot:
            for own_path, own_text in own:
                mention = re.search(re.escape(spot[0].stem) + r"(?:\.[a-z]+)?[\"'`]", own_text)
                if mention:
                    return f"{_display(own_path)}:{own_text.count(chr(10), 0, mention.start()) + 1}"
        return f"{_display(entry)}:1"

    def where(spot: Optional[tuple[Path, int]]) -> str:
        """Named in the message when the code sits in a shared file, since the location does not."""
        if spot and function.directory.resolve() not in spot[0].resolve().parents:
            return f" (in {_display(spot[0])}:{spot[1]})"
        return ""

    rights = "with the service role key, which passes row-level security" if service else "with its own rights"
    if function.verify_jwt is False:
        if verifies is None and reads is None:
            findings.append(Finding(
                SOURCE, "edge_open_to_anyone", "high" if service else "medium", at(service),
                f"function {function.name}: verify_jwt is off in config.toml and no caller check was found in its "
                f"files, so anyone who knows the address can run it {rights}. Check a JWT, a shared secret or "
                "a webhook signature inside the function, or switch verify_jwt back on",
            ))
        else:
            findings.append(Finding(
                SOURCE, "edge_verify_jwt_off", "info", at(verifies or reads),
                f"function {function.name}: verify_jwt is off in config.toml, and the function appears to check "
                "callers itself. That is the usual shape of a webhook; confirm that every path through it does",
            ))
    elif service and verifies is None:
        seen = ("it reads a credential from the request, but no call that settles who the caller is was found"
                if reads else "no caller check was found in its files")
        findings.append(Finding(
            SOURCE, "edge_service_role_no_caller_check", "low" if reads else "medium", at(service),
            f"function {function.name} uses the service role key{where(service)} and {seen}. The platform's JWT check lets in "
            "every signed-in user, and the legacy anon key is a valid JWT too, so each of them could run it with "
            "full rights. Find out who is calling (auth.getUser or getClaims) and check what they may do",
        ))
    if cors:
        findings.append(Finding(
            SOURCE, "edge_cors_any_origin", "low" if service else "info", at(cors),
            f"function {function.name} answers browsers on any website (Access-Control-Allow-Origin: *)"
            f"{where(cors)}. "
            "Name the site's own origins instead, unless every website is meant to call it",
        ))
    for rule, severity, path, line, seen in code_signs(texts):
        spot = (path, line)
        findings.append(Finding(
            SOURCE, rule, severity, at(spot),
            f"function {function.name} {seen}{where(spot)}. {_SIGN_ADVICE[rule]}",
        ))
    return findings


def run(repos: Iterable[Path], extra_dirs: Iterable[Path] = (), changed: Optional[set] = None,
        changed_since: str = "") -> CheckResult:
    result = CheckResult(id="edge_functions", title=TITLE)
    extra = [Path(p) for p in extra_dirs]
    missing = [str(path) for path in extra if not path.is_dir()]
    if missing:
        result.status = ERROR
        result.reason = "functions folder not found: " + ", ".join(missing)
        return result
    functions, configs, notes = discover(list(repos), extra)
    if not functions:
        result.status = NOT_RUN
        result.reason = "no Edge Function found under supabase/functions (or name the folder with --functions-dir)"
        return result
    if changed is not None:
        touched = {path.resolve() for function in functions for path in function.files}
        touched |= {config.resolve() for config in configs}
        folders = {function.directory.parent.resolve() for function in functions}
        # A deleted file under a functions folder is a change too (a removed check, say).
        gone = any(path.suffix in CODE_SUFFIXES and not path.exists() and folders & set(path.parents)
                   for path in changed)
        if not (touched & changed) and not gone:
            result.status = NOT_RUN
            result.reason = f"no Edge Function file changed since {changed_since}"
            return result
    for function in functions:
        result.findings += judge(function)
    result.evidence = (
        f"{len(functions)} Edge Functions read from disk: " + ", ".join(function.name for function in functions)
    )
    unstated = [function.name for function in functions if function.verify_jwt is None]
    if not configs:
        result.notes.append(
            "no supabase/config.toml was found, so every function was judged as if the platform checks the JWT"
        )
    elif unstated:
        result.notes.append(
            "not named in config.toml, so judged as if the platform checks the JWT (the default): "
            + ", ".join(unstated)
        )
    result.notes += notes
    result.notes.append(
        "Files cannot show a function deployed with --no-verify-jwt or switched in the dashboard; "
        "compare with Edge Functions > (function) > Details in the dashboard"
    )
    result.notes.append(
        "Signs, not proof: a caller check inside an imported package is not seen, and a check that is "
        "present may still not cover every path"
    )
    return result.finish()
