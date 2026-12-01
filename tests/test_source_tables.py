from pathlib import Path

from webcare import cli, source_tables


def write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def names(found) -> list[str]:
    return sorted(found.tables)


def test_supabase_js_and_rest_paths_are_found(tmp_path):
    write(tmp_path, "src/a.ts", """
        const { data } = await supabase.from("orders").select("*")
        await supabase.from('profiles').update({ name })
        await supabase . from ( `notes` ).insert(row)
        fetch(`${url}/rest/v1/audit_log?select=id`)
        fetch(base + "/rest/v1/rpc/do_thing")
    """)
    found = source_tables.scan([tmp_path])
    assert names(found) == ["audit_log", "notes", "orders", "profiles"]
    assert found.tables["orders"] == ["src/a.ts:2"]


def test_python_and_dart_clients_are_found(tmp_path):
    write(tmp_path, "app.py", 'client.table("invoices").select("*")\nclient.from_("payments").select("*")\n')
    write(tmp_path, "lib/main.dart", "final rows = await supabase.from('todos').select();\n")
    assert names(source_tables.scan([tmp_path])) == ["invoices", "payments", "todos"]


def test_storage_buckets_are_kept_apart_from_tables(tmp_path):
    write(tmp_path, "up.js", """
        await supabase.storage.from("avatars").upload(path, file)
        await supabase
          .storage
          .from('reports')
          .download(p)
        await supabase.from("files").select()
    """)
    found = source_tables.scan([tmp_path])
    assert names(found) == ["files"]
    assert sorted(found.buckets) == ["avatars", "reports"]


def test_names_built_at_run_time_are_counted_not_guessed(tmp_path):
    write(tmp_path, "dyn.ts", """
        supabase.from(tableName).select()
        supabase.from(`log_${year}`).select()
        supabase.from("ok_table").select()
        supabase.from("has-dash").select()
    """)
    found = source_tables.scan([tmp_path])
    assert names(found) == ["ok_table"]
    assert found.unresolved == ["dyn.ts:2", "dyn.ts:3", "dyn.ts:5"]


def test_schema_qualified_and_other_from_calls(tmp_path):
    write(tmp_path, "s.ts", """
        supabase.schema("private").from("secrets_table").select()
        Array.from(items)
        Buffer.from("text")
        Object.fromEntries(x)
        import x from "module"
    """)
    found = source_tables.scan([tmp_path])
    # Array.from / Buffer.from take no table; the well-known ones are left out.
    assert names(found) == ["secrets_table"]
    assert found.unresolved == []


def test_build_output_dependencies_and_big_or_binary_files_are_skipped(tmp_path):
    write(tmp_path, "node_modules/x/i.js", 'supabase.from("dep_table")')
    write(tmp_path, "dist/b.js", 'supabase.from("built_table")')
    write(tmp_path, "src/ok.js", 'supabase.from("mine")')
    (tmp_path / "blob.js").write_bytes(b"\x00\x01" + b'supabase.from("bin_table")')
    write(tmp_path, "big.js", 'supabase.from("big_table")' + " " * 200)
    found = source_tables.scan([tmp_path], max_bytes=100)
    assert names(found) == ["mine"]
    assert found.files_scanned == 1
    assert names(source_tables.scan([tmp_path], excludes=("src/*",), max_bytes=10_000)) == ["big_table"]


def test_the_tables_command_prints_names_and_contacts_nothing(tmp_path, capsys, monkeypatch):
    write(tmp_path, "src/a.ts", 'supabase.from("orders")\nsupabase.from(t)\nsupabase.storage.from("pics")\n')
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    code = cli.main(["tables", "--repo", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "orders" in out and "src/a.ts:1" in out
    assert "--table orders" in out
    assert "1 call" in out and "could not be read" in out      # the dynamic one
    assert "pics" in out and "bucket" in out
    assert "not called from this source" in out               # what the list does not cover


def test_the_tables_command_says_when_nothing_was_found(tmp_path, capsys):
    write(tmp_path, "readme.md", "nothing here")
    assert cli.main(["tables", "--repo", str(tmp_path)]) == 0
    assert "no table name" in capsys.readouterr().out


def test_same_named_methods_of_other_libraries_are_not_reported(tmp_path):
    write(tmp_path, "ui.js", """
        I.table($('atTable'), H, rows)
        H.table("summary")
        var b = p.from("FFFFFFFFC0", "hex")
        k.from(r)
        db.table(name).select("*")
    """)
    write(tmp_path, "vendor/lib.min.js", 'x.from("not_a_table")')
    found = source_tables.scan([tmp_path])
    assert names(found) == []
    assert found.unresolved == ["ui.js:6"]      # only the call a query follows
