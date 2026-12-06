"""Is the function in the database the one in the file?

A review of SQL files says nothing about a database until the two are compared. This
module reads CREATE FUNCTION statements from files and prints ONE read-only SELECT. An
administrator, or a read-only connector, runs it where they already have access; the
answer says, for each function, whether the database holds the same body.

Nothing is contacted from here. The statement returns names and yes/no facts: it compares
`md5(prosrc)` inside the database with a hash worked out from the file, so no function
body leaves the database.

Limits, printed with the statement:

- The last definition of a function in the files given, in the order given, is the one
  compared. Pass the files in the order they were applied.
- A function written with a SQL-standard body (BEGIN ATOMIC ... END) is stored in another
  form and cannot be compared this way; it is listed as skipped.
- The hash is of the text between the quotes. A database that stores text in an encoding
  other than UTF-8 would hash it differently.
- "same body" says nothing about who may call the function. The statement also returns
  SECURITY DEFINER and the function's settings, and whether anon and authenticated may
  execute it, so that those can be read against the file as well.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from .functions_static import _create_signature, _line_of, _split_name, _string_values
from .live import assert_single_select
from .model import Refusal


@dataclass(frozen=True)
class Definition:
    signature: str      # schema.name(type, type), as to_regprocedure reads it
    body_md5: str
    where: str          # file:line of the definition that was hashed


@dataclass
class Collected:
    definitions: list[Definition]
    skipped: list[str]  # "signature (file:line): why"


def collect(sql_files: Sequence[Path]) -> Collected:
    try:
        from pglast import ast, parse_sql
    except ImportError as error:  # installed together with pgrls
        raise Refusal("this command needs pglast, which is installed together with pgrls") from error

    latest: dict[str, Definition] = {}
    skipped: dict[str, str] = {}
    for path in sql_files:
        text = Path(path).read_text(encoding="utf-8")
        try:
            statements = parse_sql(text)
        except Exception as error:  # pglast raises its own parse error type
            raise Refusal(f"{path}: not read as SQL ({type(error).__name__}); psql commands such as "
                          "\\set or \\i cannot be parsed, remove them or pass the plain SQL") from error
        for raw in statements:
            statement = raw.stmt
            if not isinstance(statement, ast.CreateFunctionStmt):
                continue
            schema, name = _split_name(_string_values(statement.funcname))
            signature = f"{schema}.{name}({', '.join(_create_signature(statement))})"
            where = f"{Path(path).name}:{_line_of(text, raw.stmt_location or 0)}"
            body = None
            for option in statement.options or ():
                if option.defname == "as" and isinstance(option.arg, tuple):
                    parts = _string_values(option.arg)
                    if len(parts) == 1:  # two strings is a C function: object file and symbol
                        body = parts[0]
            latest.pop(signature, None)
            skipped.pop(signature, None)
            if body is None:
                skipped[signature] = f"{signature} ({where}): no quoted body to hash (SQL-standard body or C function)"
            else:
                latest[signature] = Definition(signature, hashlib.md5(body.encode("utf-8")).hexdigest(), where)
    return Collected(sorted(latest.values(), key=lambda d: d.signature), sorted(skipped.values()))


def _literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_sql(definitions: Sequence[Definition]) -> str:
    """One SELECT; names and yes/no facts only."""
    if not definitions:
        raise Refusal("no CREATE FUNCTION with a quoted body was found in the files given")
    rows = ",\n    ".join(
        f"({_literal(d.signature)}, {_literal(d.body_md5)}, {_literal(d.where)})" for d in definitions
    )
    sql = f"""select
  e.signature,
  e.defined_at,
  p.oid is not null as found,
  pg_catalog.md5(p.prosrc) = e.body_md5 as same_body,
  p.prosecdef as security_definer,
  p.proconfig as settings,
  pg_catalog.has_function_privilege('anon', p.oid, 'EXECUTE') as anon_may_execute,
  pg_catalog.has_function_privilege('authenticated', p.oid, 'EXECUTE') as authenticated_may_execute
from (values
    {rows}
) as e(signature, body_md5, defined_at)
left join pg_catalog.pg_proc p on p.oid = pg_catalog.to_regprocedure(e.signature)
order by 1"""
    assert_single_select(sql)
    return sql


def render(collected: Collected) -> str:
    lines = [
        f"-- {len(collected.definitions)} function(s) from the files given. One read-only statement:",
        "-- it returns names and yes/no facts, never a function body.",
        "--   found = false     the database has no function with this name and these argument types",
        "--   same_body = false the database holds a different body: read both before trusting either",
        "-- The last definition in the files, in the order given, is the one compared. Who may call a",
        "-- function is not part of 'same body': read the last four columns against the file as well.",
    ]
    for note in collected.skipped:
        lines.append(f"-- skipped: {note}")
    lines.append(build_sql(collected.definitions) + ";")
    return "\n".join(lines)
