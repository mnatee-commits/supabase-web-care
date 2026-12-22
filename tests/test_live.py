import pytest

from webcare import live
from webcare.model import Refusal
from webcare.targets import get_target

ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent

psycopg = pytest.importorskip("psycopg")


def test_extra_checks_file_holds_only_selects():
    checks = live.load_extra_checks()
    assert [check.id for check in checks] == [
        "update_without_select",
        "update_all_columns",
        "auth_role_deprecated",
        "storage_upsert_incomplete",
        "secdef_trusts_current_user",
        "default_function_privileges",
        "default_function_privileges_platform",
        "default_table_privileges",
        "extension_net_callable",
        "extension_in_public",
        "extension_vault_reachable",
        "extension_cron_reachable",
        "realtime_table_without_rls",
        "realtime_messages_open",
        "realtime_messages_open_to_signed_in",
        "view_runs_as_owner",
        "schema_usable_but_unchecked",
        "matview_readable_by_api_roles",
        "secdef_takes_user_id",
        "secdef_takes_tenant_id",
        "auth_hook_callable_by_api_role",
        "auth_hook_sets_role_claim",
        "policy_any_signed_in",
        "policy_always_true",
        "policy_read_always_true",
    ]


@pytest.mark.parametrize(
    "sql",
    [
        "delete from public.orders",
        "select 1; drop table public.orders",
        "with gone as (delete from public.orders returning *) select * from gone",
        "select pg_catalog.set_config('x', 'y', false); select 1",
        "update public.orders set total = 0",
        "",
    ],
)
def test_non_select_statements_are_refused(sql):
    with pytest.raises(Refusal):
        live.assert_single_select(sql)


def test_keywords_inside_string_literals_are_allowed():
    live.assert_single_select("select 'UPDATE' as cmd, 'drop; it''s fine' as note")


def test_audit_role_is_accepted_and_reads_no_rows(pg):
    target = get_target(pg.config, "bad")
    connection, endpoint, facts = live.open_checked(target, pg.auditor_bad, False, False)
    try:
        assert endpoint.user == "webcare_auditor"
        assert not facts.privileged and facts.tx_read_only
        assert facts.relations_total > 0
        assert facts.relations_readable == 0 and facts.relations_writable == 0
        # Through PUBLIC, the audit role can read pg_net's queue; it is reported, not refused.
        assert facts.pg_net_readable == ("net._http_response", "net.http_request_queue")
        assert len(facts.exposures()) == 1 and "API keys" in facts.exposures()[0]
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("select count(*) from public.orders")
    finally:
        connection.close()


def test_session_is_read_only_even_for_an_administrator(pg):
    connection = live.connect(pg.admin_bad)
    try:
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            connection.execute("create table public.should_not_exist (id int)")
        connection.rollback()
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            connection.execute("delete from public.orders")
    finally:
        connection.close()


def test_privileged_role_is_refused_unless_overridden(pg):
    target = get_target(pg.config, "bad")
    with pytest.raises(Refusal, match="superuser"):
        live.open_checked(target, pg.admin_bad, False, False)
    connection, _, facts = live.open_checked(target, pg.admin_bad, False, True)
    connection.close()
    assert facts.privileged


def test_override_is_not_available_for_real_data(pg):
    for name in ("real-copy", "prod"):
        target = get_target(pg.config, name)
        with pytest.raises(Refusal, match="owner"):
            live.open_checked(target, pg.auditor_bad, False, False)
        with pytest.raises(Refusal, match="throwaway"):
            live.open_checked(target, pg.admin_bad, True, True)
    connection, _, _ = live.open_checked(get_target(pg.config, "real-copy"), pg.auditor_bad, True, False)
    connection.close()


def test_wrong_database_is_refused_before_connecting(pg):
    with pytest.raises(Refusal, match="Refusing to connect"):
        live.open_checked(get_target(pg.config, "good"), pg.auditor_bad, False, False)


def test_extra_checks_on_both_schemas(pg):
    def run(dsn):
        connection = live.connect(dsn)
        try:
            return live.run_extra_checks(connection, ["public"], "test")
        finally:
            connection.close()

    bad = run(pg.auditor_bad)
    assert bad.status == "FINDINGS"
    assert {(f.rule, f.location) for f in bad.findings} == {
        ("update_without_select", "public.docs.docs_update_own"),
        ("auth_role_deprecated", "public.tickets.tickets_signed_in"),
        ("policy_any_signed_in", "public.tickets.tickets_signed_in"),
        ("policy_read_always_true", "public.orders.orders_read_all"),
        ("storage_upsert_incomplete", "storage.objects (role authenticated)"),
        ("view_runs_as_owner", "public.orders_view"),  # a view anon reads, without security_invoker
        ("extension_in_public", "public (extension pg_trgm)"),
        ("update_all_columns", "public.batches (role authenticated)"),  # counter the policy does not pin
    }
    good = run(pg.auditor_good)
    assert good.status == "PASS" and not good.findings


def test_anon_readable_relations_come_from_grants(pg):
    connection = live.connect(pg.auditor_bad)
    try:
        assert live.anon_readable_relations(connection, "public") == ["notes", "orders_view", "tickets"]
        assert live.schema_exists(connection, "storage")
        assert not live.schema_exists(connection, "no_such_schema")
    finally:
        connection.close()


def _open(pg, name, dsn):
    target = get_target(pg.config, name)
    connection, _endpoint, _facts = live.open_checked(target, dsn, False, False)
    return target, connection


def _by_rule(result):
    grouped = {}
    for finding in result.findings:
        grouped.setdefault(finding.rule, []).append(finding)
    return grouped


def test_functions_open_to_anon_are_reported_with_the_route(pg):
    target, connection = _open(pg, "fbad", pg.auditor_fbad)
    try:
        result = live.run_function_exposure(connection, target, "test")
    finally:
        connection.close()
    found = {f.location: f for f in _by_rule(result)["secdef_anon_executable"]}
    assert set(found) == {
        "public.list_everything()",
        "public.report_everything()",
        "public.worker_only()",
    }
    # No allowlist declared yet, so these still need triage: medium, not high.
    assert {f.severity for f in found.values()} == {"medium"}
    assert "gives to PUBLIC" in found["public.report_everything()"].message
    assert "directly to anon" in found["public.worker_only()"].message
    assert result.status == "FINDINGS"
    assert any("declares no expected_anon_functions" in note for note in result.notes)


def test_declared_public_functions_are_quiet_and_new_ones_are_high(pg):
    target, connection = _open(pg, "fgood", pg.auditor_fgood)
    try:
        clean = live.run_function_exposure(connection, target, "test")
    finally:
        connection.close()
    assert clean.status == "PASS" and not clean.findings

    target, connection = _open(pg, "fgood-undeclared", pg.auditor_fgood)
    try:
        undeclared = live.run_function_exposure(connection, target, "test")
    finally:
        connection.close()
    assert [f.location for f in undeclared.findings] == ["public.site_banner()"]


def test_allowlist_entries_that_match_nothing_are_reported(pg):
    target, connection = _open(pg, "fgood-stale", pg.auditor_fgood)
    try:
        result = live.run_function_exposure(connection, target, "test")
    finally:
        connection.close()
    grouped = _by_rule(result)
    assert "secdef_anon_executable" not in grouped  # the bare name matched site_banner
    missing = grouped["expected_anon_function_missing"]
    assert [f.location for f in missing] == ["public.retired_page(text, uuid)"]
    assert missing[0].severity == "low"


def test_an_allowlist_makes_unlisted_functions_high(pg, tmp_path):
    config = tmp_path / "webcare.toml"
    declared = get_target(pg.config, "fbad")
    config.write_text(
        f'[[target]]\nname = "fbad"\nenv = "local"\ndata = "synthetic"\ndb = "{declared.db}"\n'
        'expected_anon_functions = ["public.list_everything()"]\n'
    )
    target = get_target(config, "fbad")
    connection, _endpoint, _facts = live.open_checked(target, pg.auditor_fbad, False, False)
    try:
        result = live.run_function_exposure(connection, target, "test")
    finally:
        connection.close()
    grouped = _by_rule(result)
    assert {f.location: f.severity for f in grouped["secdef_anon_executable"]} == {
        "public.report_everything()": "high",
        "public.worker_only()": "high",
    }
    # Allowed for anon, but still open to every role through PUBLIC.
    assert [f.location for f in grouped["secdef_public_execute"]] == ["public.list_everything()"]


def test_guard_that_trusts_current_user_and_default_privileges_are_found(pg):
    target, connection = _open(pg, "fbad", pg.auditor_fbad)
    try:
        result = live.run_extra_checks(connection, target.schemas, "test")
    finally:
        connection.close()
    grouped = _by_rule(result)
    assert [f.location for f in grouped["secdef_trusts_current_user"]] == ["private.guard()"]
    # trusts the id it is handed; the ones that ask who is calling, directly or through a
    # helper, and the one closed to the API roles are left alone
    takes = grouped["secdef_takes_user_id"]
    assert [f.location for f in takes] == [
        "public.notes_by_member(member_id bigint)", "public.notes_of(p_user_id uuid)",
        "public.notes_unguarded(p_user_id uuid)"]
    tenant = grouped["secdef_takes_tenant_id"]
    # asks who is calling but never tests the id; falls back to the caller's own, untested;
    # only a NULL test; check commented out. Those that refuse the id, compare it, or hand it
    # to a helper are left alone.
    assert [f.location for f in tenant] == [
        "public.clinic_emails(p_clinic_id uuid)", "public.clinic_emails_nullcheck(p_clinic_id uuid)",
        "public.clinic_emails_unguarded(tenant_id uuid)", "public.clinic_notice(p_clinic_id uuid, p_text text)"]
    assert all(f.severity == "low" for f in tenant) and "p_clinic_id" in tenant[0].message
    # hooks: granted to Auth by name but authenticated never revoked; left on the default grants.
    # The one only Auth may call is left alone.
    hooks = grouped["auth_hook_callable_by_api_role"]
    assert [f.location for f in hooks] == [
        "public.before_user_created(payload jsonb)", "public.custom_access_token_hook(event jsonb)"]
    assert all(f.severity == "medium" for f in hooks)
    assert ". authenticated may call" in hooks[0].message
    assert ". anon and authenticated may call" in hooks[1].message
    # writes the role claim, by jsonb_set and by jsonb_build_object; open or closed makes no difference
    role_claim = grouped["auth_hook_sets_role_claim"]
    assert [f.location for f in role_claim] == [
        "public.custom_access_token_hook(event jsonb)", "public.token_hook_closed(event jsonb)"]
    assert all(f.severity == "low" for f in role_claim)
    takes = takes[1:]
    assert "p_user_id" in takes[0].message and "authenticated may call" in takes[0].message and "anon and" not in takes[0].message
    signed_in = {f.location: f.message for f in grouped["policy_any_signed_in"]}
    assert sorted(signed_in) == ["public.notes.members_add", "public.notes.members_read"]
    always = {f.location: f.message for f in grouped["policy_always_true"]}
    reads = {f.location: f.message for f in grouped["policy_read_always_true"]}
    assert list(reads) == ["public.ref_codes.ref_all"] and "ALL for public" in reads["public.ref_codes.ref_all"]
    assert list(always) == ["public.notes.all_open"] and "DELETE for authenticated: USING (true)" in always["public.notes.all_open"]
    assert "(USING)" in signed_in["public.notes.members_read"] and "(WITH CHECK)" in signed_in["public.notes.members_add"]
    defaults = grouped["default_function_privileges"]
    assert len(defaults) == 1 and defaults[0].location.startswith("public (functions created by ")
    assert "anon, authenticated" in defaults[0].message
    assert "PUBLIC through the built-in default" in defaults[0].message
    assert "supabase_admin" not in defaults[0].location
    platform = grouped["default_function_privileges_platform"]
    assert [f.severity for f in platform] == ["info"] and "supabase_admin" in platform[0].location
    tables = grouped["default_table_privileges"]
    assert len(tables) == 1 and tables[0].location.startswith("public (tables created by ")
    assert "anon, authenticated" in tables[0].message and "service_role" not in tables[0].message
    assert tables[0].severity == "low"
    net = grouped["extension_net_callable"]
    assert sorted(f.location for f in net) == ["schema net (role anon)", "schema net (role authenticated)"]
    assert net[0].severity == "medium" and "http_post" in net[0].message
    # The checking role does not own schema net, so the detail must not advise a REVOKE.
    assert "has no effect" in net[0].message and "drop extension pg_net" in net[0].message
    vault = grouped["extension_vault_reachable"]
    assert [(f.location, f.severity) for f in vault] == [("schema vault (role authenticated)", "high")]
    assert "decrypted_secrets" in vault[0].message
    cron = grouped["extension_cron_reachable"]
    assert [f.location for f in cron] == ["schema cron (role authenticated)"] and "schedule" in cron[0].message
    assert [(f.location, f.severity) for f in grouped["realtime_table_without_rls"]] == [("public.live_feed", "high")]
    assert sorted(f.location for f in grouped["realtime_messages_open"]) == [
        "realtime.messages.anyone_listens", "realtime.messages.anyone_sends"]
    assert [f.location for f in grouped["realtime_messages_open_to_signed_in"]] == ["realtime.messages.members_all"]
    assert [f.location for f in grouped["matview_readable_by_api_roles"]] == ["public.cached_totals"]
    assert [f.location for f in grouped["view_runs_as_owner"]] == ["public.owner_view"]
    assert "public.invoker_view" not in " ".join(f.location for f in grouped["view_runs_as_owner"])
    assert "api_extra" in [f.location for f in grouped["schema_usable_but_unchecked"]]
    assert not any("could not run" in note for note in result.notes)


def test_comments_and_strings_naming_current_user_do_not_count(pg):
    target, connection = _open(pg, "fgood", pg.auditor_fgood)
    try:
        result = live.run_extra_checks(connection, target.schemas, "test")
    finally:
        connection.close()
    grouped = _by_rule(result)
    assert "secdef_trusts_current_user" not in grouped
    assert "secdef_takes_user_id" not in grouped and "policy_any_signed_in" not in grouped
    assert "secdef_takes_tenant_id" not in grouped
    assert "auth_hook_callable_by_api_role" not in grouped and "auth_hook_sets_role_claim" not in grouped
    assert "policy_always_true" not in grouped and "policy_read_always_true" not in grouped
    assert "default_function_privileges" not in grouped
    assert "default_table_privileges" not in grouped
    assert not any(rule.startswith(("extension_", "realtime_", "view_runs")) for rule in grouped)
    assert not any("could not run" in note for note in result.notes)


def test_an_administrator_that_is_not_a_superuser_can_remove_the_audit_role(pg):
    """`postgres` on Supabase is not a superuser; the drop script must still work for it."""
    import secrets as _secrets

    import psycopg
    from psycopg.conninfo import make_conninfo

    drop_sql = (ROOT / "sql" / "auditor-role-drop.sql").read_text()
    role_sql = (ROOT / "sql" / "auditor-role.sql").read_text().replace("webcare_auditor", "webcare_auditor_tmp")
    drop_sql = drop_sql.replace("webcare_auditor", "webcare_auditor_tmp")
    manager, password = "webcare_t_manager_" + _secrets.token_hex(3), _secrets.token_urlsafe(18)
    with psycopg.connect(pg.admin_bad, autocommit=True) as admin:
        admin.execute(
            psycopg.sql.SQL("create role {} login createrole nosuperuser password {}").format(
                psycopg.sql.Identifier(manager), psycopg.sql.Literal(password)))
        try:
            with psycopg.connect(make_conninfo(pg.admin_bad, user=manager, password=password), autocommit=True) as plain:
                plain.execute(role_sql)
                plain.execute(drop_sql)
                left = plain.execute("select count(*) from pg_roles where rolname = 'webcare_auditor_tmp'").fetchone()[0]
            assert left == 0
        finally:
            admin.execute("drop role if exists webcare_auditor_tmp")
            admin.execute(psycopg.sql.SQL("drop role if exists {}").format(psycopg.sql.Identifier(manager)))


def _exposure(rows, expected=()):
    from webcare.model import CheckResult

    result = CheckResult(id="functions_live", title="t", evidence="e")
    return live.judge_function_exposure(result, rows, True, ["public", "private"], expected)


def test_execute_without_schema_usage_is_not_reported_as_callable():
    """anon holding EXECUTE in a schema it may not use cannot call the function."""
    rows = [
        {"schema_name": "private", "function_name": "helper", "arg_types": "",
         "public_may": True, "anon_may": True, "anon_reaches_schema": False},
        {"schema_name": "public", "function_name": "open_one", "arg_types": "",
         "public_may": False, "anon_may": True, "anon_reaches_schema": True},
    ]
    result = _exposure(rows, expected=["public.banner()"])
    found = {f.location: (f.rule, f.severity) for f in result.findings}
    assert found["private.helper()"] == ("secdef_behind_schema_usage", "low")
    assert found["public.open_one()"] == ("secdef_anon_executable", "high")
    assert any("anon may execute 1;" in note for note in result.notes)
    assert any("1 more hold EXECUTE" in note for note in result.notes)


def test_an_expected_function_in_a_closed_schema_is_reported_as_missing():
    rows = [{"schema_name": "private", "function_name": "banner", "arg_types": "",
             "public_may": False, "anon_may": True, "anon_reaches_schema": False}]
    result = _exposure(rows, expected=["private.banner()"])
    assert {f.rule for f in result.findings} == {"secdef_behind_schema_usage", "expected_anon_function_missing"}


def test_a_snapshot_from_before_the_schema_flag_is_judged_as_before():
    rows = [{"schema_name": "private", "function_name": "helper", "arg_types": "",
             "public_may": True, "anon_may": True}]
    result = _exposure(rows)
    assert [f.rule for f in result.findings] == ["secdef_anon_executable"]


def test_live_functions_in_a_schema_anon_may_not_use(pg):
    import psycopg
    from psycopg.rows import dict_row

    with psycopg.connect(pg.admin_bad, autocommit=True) as admin:
        admin.execute("create schema if not exists webcare_closed")
        admin.execute("revoke all on schema webcare_closed from public")
        admin.execute(
            "create or replace function webcare_closed.helper() returns int language sql "
            "security definer set search_path = '' as 'select 1'")
        try:
            with psycopg.connect(pg.admin_bad, row_factory=dict_row) as connection:
                rows = connection.execute(live._DEFINER_FUNCTIONS_SQL, {"schemas": ["webcare_closed"]}).fetchall()
            assert [(r["anon_may"], r["anon_reaches_schema"]) for r in rows] == [(True, False)]
        finally:
            admin.execute("drop schema webcare_closed cascade")


def _finding(rule, location, severity="high"):
    from webcare.model import Finding
    return Finding(source="pgrls", rule=rule, severity=severity, location=location, message="pgrls text")


def test_pgrls_anon_claims_are_lowered_only_where_the_catalog_contradicts_them():
    from webcare.model import CheckResult
    result = CheckResult(id="rls_live", title="t")
    result.findings.extend([
        _finding("SEC038", "public.flags.flags_service_all"),      # TO service_role
        _finding("SEC038", "public.pages.pages_read"),             # TO anon, authenticated
        _finding("SEC038", "public.gone.gone_policy"),             # not in the catalog
        _finding("SEC042", "private.admin_list_users"),            # anon may not use private
        _finding("SEC042", "public.support_contact"),              # anon may use public
        _finding("SEC002", "public.flags"),                        # other rules untouched
    ])
    result.finish()
    policies = {"public.flags.flags_service_all": ("service_role",),
                "public.pages.pages_read": ("anon", "authenticated")}
    functions = {"private.admin_list_users": False, "public.support_contact": True}
    live.reclassify_pgrls(result, policies, functions)
    got = {(f.rule, f.location): f for f in result.findings}
    assert got[("SEC038", "public.flags.flags_service_all")].severity == "info"
    assert "applies only to service_role" in got[("SEC038", "public.flags.flags_service_all")].message
    assert got[("SEC038", "public.flags.flags_service_all")].message.endswith("pgrls text")
    assert got[("SEC038", "public.pages.pages_read")].severity == "high"
    assert got[("SEC038", "public.gone.gone_policy")].severity == "high"
    assert got[("SEC042", "private.admin_list_users")].severity == "low"
    assert got[("SEC042", "public.support_contact")].severity == "high"
    assert got[("SEC002", "public.flags")].severity == "high"
    assert len(result.findings) == 6
    assert any("lowered 1 pgrls finding(s) about anonymous reads" in n and "1 about anonymous function calls" in n
               for n in result.notes)


def test_nothing_to_lower_leaves_the_result_as_it_was():
    from webcare.model import CheckResult
    result = CheckResult(id="rls_live", title="t")
    result.findings.append(_finding("SEC038", "public.pages.pages_read"))
    result.finish()
    live.reclassify_pgrls(result, {"public.pages.pages_read": ("public",)}, {})
    assert result.findings[0].severity == "high" and not result.notes


def test_pgrls_context_reads_policy_roles_and_schema_reach(pg):
    connection = live.connect(pg.auditor_bad)
    try:
        policies, functions = live.pgrls_context(connection, ["public"])
    finally:
        connection.close()
    assert policies and all(isinstance(roles, tuple) for roles in policies.values())
    assert "public.orders.orders_read_all" in policies
    assert all(isinstance(reach, bool) for reach in functions.values())
