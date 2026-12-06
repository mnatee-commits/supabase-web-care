import hashlib

import pytest

from webcare import cli, function_match, live
from webcare.model import Refusal

pytest.importorskip("pglast")

FIRST = """
create function public.clerks_of(p_site_id uuid) returns setof text
language sql security definer set search_path = ''
as $$ select 'old' $$;
create or replace function app.total(a integer, b integer default 0, out c integer)
language plpgsql as $body$
begin
  c := a + b;  -- it's quoted with another tag, and holds a ' quote
end
$body$;
"""
SECOND = """
begin;
create or replace function public.clerks_of(p_site_id uuid) returns setof text
language sql security definer set search_path = ''
as $function$
  select 'new'
$function$;
create function public.add_one(i int) returns int language sql
begin atomic select i + 1; end;
commit;
"""


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_the_last_definition_in_file_order_is_hashed_as_the_database_stores_it(tmp_path):
    files = [write(tmp_path, "001.sql", FIRST), write(tmp_path, "002.sql", SECOND)]
    found = function_match.collect(files)
    by_name = {d.signature: d for d in found.definitions}
    assert sorted(by_name) == ["app.total(int4, int4)", "public.clerks_of(uuid)"]
    # prosrc is the text between the quotes, byte for byte
    assert by_name["public.clerks_of(uuid)"].body_md5 == hashlib.md5("\n  select 'new'\n".encode()).hexdigest()
    assert by_name["public.clerks_of(uuid)"].where == "002.sql:3"
    assert by_name["app.total(int4, int4)"].where == "001.sql:5"   # OUT argument is not part of the signature
    assert found.skipped == ["public.add_one(int4) (002.sql:8): no quoted body to hash (SQL-standard body or C function)"]
    # given the other way round, the older body is the last one
    older = {d.signature: d for d in function_match.collect(files[::-1]).definitions}
    assert older["public.clerks_of(uuid)"].body_md5 == hashlib.md5(" select 'old' ".encode()).hexdigest()


def test_the_statement_is_one_select_that_returns_no_body(tmp_path):
    found = function_match.collect([write(tmp_path, "a.sql", FIRST)])
    sql = function_match.build_sql(found.definitions)
    live.assert_single_select(sql)
    assert "to_regprocedure(e.signature)" in sql and "md5(p.prosrc) = e.body_md5" in sql
    assert sql.count("prosrc") == 1          # compared, never selected
    assert "select 'old'" not in sql and "c := a + b" not in sql
    with pytest.raises(Refusal):
        function_match.build_sql([])


def test_the_command_prints_the_statement_and_contacts_nothing(tmp_path, capsys, monkeypatch):
    path = write(tmp_path, "fix.sql", SECOND)
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    assert cli.main(["match-functions", "--sql-file", str(path)]) == 0
    out = capsys.readouterr().out
    assert "-- 1 function(s)" in out and "-- skipped: public.add_one(int4)" in out
    assert "('public.clerks_of(uuid)'," in out and out.rstrip().endswith("order by 1;")
    assert cli.main(["match-functions", "--sql-file", str(tmp_path / "missing.sql")]) == cli.EXIT_REFUSED


def test_a_file_that_is_not_plain_sql_is_refused_with_a_reason(tmp_path):
    with pytest.raises(Refusal) as refusal:
        function_match.collect([write(tmp_path, "psql.sql", "\\set ON_ERROR_STOP on\nselect 1;")])
    assert "psql commands" in str(refusal.value)


def test_the_hash_matches_what_postgres_stores(pg):
    import psycopg

    body = "\n  select 'ก' || $1  -- non-ASCII and a comment\n"
    with psycopg.connect(pg.admin_bad, autocommit=True) as connection:
        connection.execute("create schema if not exists fmatch")
        connection.execute("create or replace function fmatch.f(text) returns text language sql as $f$" + body + "$f$")
        stored = connection.execute("select md5(prosrc) from pg_proc where oid = 'fmatch.f(text)'::regprocedure").fetchone()[0]
        connection.execute("drop schema fmatch cascade")
    assert stored == hashlib.md5(body.encode("utf-8")).hexdigest()
