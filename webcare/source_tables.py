"""Table names the application's own source code asks the Data API for.

Reads files on disk only: nothing is fetched and no deployed site is opened.
It looks for the calls that name a table (`.from("x")` in supabase-js and
Dart, `.table("x")` and `.from_("x")` in supabase-py) and for `/rest/v1/x`
paths. The result is a list for a person to read and then pass to the
anonymous probe with `--table`; the probe is never started from here.

Limits, the first three stated wherever the list is shown:

- A name built at run time (a variable, a template with `${...}`) cannot be
  read. Such calls are counted with their location, never guessed.
- `supabase.storage.from("x")` names a bucket, not a table; buckets are
  listed apart.
- Minified bundles (`*.min.*`) and the directories the credential scan skips
  are not read. A `.table(...)` call, or a call whose name cannot be read,
  counts only when a query follows it or its receiver is a Supabase client,
  because other libraries have methods of the same names.
- A table the code never calls is not on the list. That says nothing about
  whether visitors can read it: with a database connection, `check` asks the
  catalog instead, which sees every table.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .secret_scan import DEFAULT_MAX_BYTES, SKIP_DIRS, _iter_files

_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,62}$")
# .from( / .from_( / .table( with whatever comes first inside the parentheses.
_CALL = re.compile(r"\.\s*(from_?|table)\s*\(\s*([^)\n]{0,200})")
# One quoted argument and nothing else: Buffer.from("ff", "hex") is not a table call.
_LITERAL = re.compile(r"""^(?:"([^"\\\n]*)"|'([^'\\\n]*)'|`([^`\\\n]*)`)\s*$""")
_QUERY_AFTER = re.compile(r"\)\s*\.\s*(?:select|insert|update|upsert|delete)\s*\(")
_CLIENT_BEFORE = re.compile(r"supabase[\w$]*(?:\s*\.\s*schema\s*\([^)]*\))?\s*$", re.IGNORECASE)
_STORAGE_BEFORE = re.compile(r"\.\s*storage\s*$")
_REST_PATH = re.compile(r"/rest/v1/([A-Za-z_][A-Za-z0-9_$]{0,62})(?![A-Za-z0-9_$/])")
# Receivers whose .from() is JavaScript's own and never names a table.
_NOT_A_CLIENT = re.compile(
    r"(?:\b(?:Array|Buffer|Object|Set|Map|Uint8Array|Uint16Array|Uint32Array|Int8Array|Int16Array|"
    r"Int32Array|Float32Array|Float64Array|BigInt64Array|BigUint64Array|Observable|Readable|"
    r"Stream|DateTime|Iterator|AsyncIterator|ReadableStream|Record|List)\s*)$"
)
_REST_RESERVED = frozenset({"rpc"})


@dataclass
class SourceTables:
    tables: dict[str, list[str]] = field(default_factory=dict)   # name -> ["path:line", ...]
    buckets: dict[str, list[str]] = field(default_factory=dict)
    unresolved: list[str] = field(default_factory=list)          # "path:line" of calls not read
    files_scanned: int = 0


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _closing_paren(text: str, start: int, limit: int = 400) -> int:
    """Offset of the parenthesis that closes the call whose arguments begin at `start`, or -1."""
    depth = 0
    for offset in range(start, min(len(text), start + limit)):
        char = text[offset]
        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                return offset
            depth -= 1
    return -1


def scan_text(text: str, display_path: str, found: SourceTables) -> None:
    for match in _CALL.finditer(text):
        before = text[max(0, match.start() - 60):match.start()]
        if _NOT_A_CLIENT.search(before):
            continue
        where = f"{display_path}:{_line(text, match.start())}"
        is_bucket = match.group(1) != "table" and bool(_STORAGE_BEFORE.search(before))
        # Other libraries have .from() and .table() too (a UI helper, a byte buffer). A call
        # counts as a database call when a query follows it or the receiver is a Supabase client.
        close = _closing_paren(text, match.start(2))
        looks_like_query = bool(
            _CLIENT_BEFORE.search(before) or (close >= 0 and _QUERY_AFTER.match(text, close))
        )
        literal = _LITERAL.match(match.group(2))
        name = next((g for g in literal.groups() if g is not None), None) if literal else None
        if name is None or "${" in name or not _IDENTIFIER.match(name):
            if looks_like_query and not is_bucket:
                found.unresolved.append(where)
            continue
        if match.group(1) == "table" and not looks_like_query:
            continue
        (found.buckets if is_bucket else found.tables).setdefault(name, []).append(where)
    for match in _REST_PATH.finditer(text):
        name = match.group(1)
        if name not in _REST_RESERVED:
            found.tables.setdefault(name, []).append(f"{display_path}:{_line(text, match.start())}")


def scan(roots: Sequence[Path], excludes: Iterable[str] = (), max_bytes: int = DEFAULT_MAX_BYTES) -> SourceTables:
    found = SourceTables()
    excludes = tuple(excludes)
    for root in roots:
        for path, relative in _iter_files(Path(root), excludes, SKIP_DIRS):
            try:
                if path.stat().st_size > max_bytes:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:8192] or ".min." in path.name:
                continue  # binary, or a minified third-party bundle
            found.files_scanned += 1
            scan_text(data.decode("utf-8", errors="replace"), relative, found)
    return found


def render(found: SourceTables, shown: int = 3) -> str:
    """Plain text for a person: the names, where each was seen, and what the list leaves out."""
    lines: list[str] = []
    if found.tables:
        lines.append(f"{len(found.tables)} table name(s) found in {found.files_scanned} source files:")
        for name in sorted(found.tables):
            places = found.tables[name]
            more = f" and {len(places) - shown} more" if len(places) > shown else ""
            lines.append(f"  {name}  ({', '.join(places[:shown])}{more})")
        lines.append("")
        lines.append("To ask what an anonymous visitor sees on these, read the list, then pass:")
        lines.append("  " + " ".join(f"--table {name}" for name in sorted(found.tables)))
    else:
        lines.append(f"no table name found in {found.files_scanned} source files")
    if found.unresolved:
        places = ", ".join(found.unresolved[:shown * 2])
        more = f" and {len(found.unresolved) - shown * 2} more" if len(found.unresolved) > shown * 2 else ""
        lines.append("")
        lines.append(
            f"{len(found.unresolved)} call(s) name a table at run time and could not be read "
            f"({places}{more}); look at them yourself"
        )
    if found.buckets:
        lines.append("")
        lines.append(
            "Storage bucket name(s), not tables, so not for --table: " + ", ".join(sorted(found.buckets))
        )
    lines.append("")
    lines.append(
        "This list is what the source code asks for. A table not called from this source is not "
        "on it, and that says nothing about whether visitors can read it: with a database "
        "connection, `check` asks the catalog, which sees every table."
    )
    return "\n".join(lines)
