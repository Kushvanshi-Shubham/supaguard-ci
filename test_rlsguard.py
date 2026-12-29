"""Run with: python -m unittest"""
import tempfile
import unittest
from pathlib import Path

import rlsguard

KEY = "const db = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'));\n"
CORS = "const cors = {'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey'};\n"
HEAD = "const auth = req.headers.get('Authorization');\n"


class Base(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, body in files.items():
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")
            found = []
            for check in (rlsguard.scan_sql_migrations, rlsguard.scan_config_toml,
                          rlsguard.scan_edge_functions, rlsguard.scan_secrets):
                found += check(root)
            return sorted(f.rule_id for f in found)

    def sql(self, *bodies):
        return self.scan({f"supabase/migrations/{i}.sql": b for i, b in enumerate(bodies)})

    def edge(self, body):
        return self.scan({"supabase/functions/x/index.ts": body})


class Sql(Base):
    T = "CREATE TABLE notes (id int); ALTER TABLE notes ENABLE ROW LEVEL SECURITY;"

    def test_table_without_rls(self):
        self.assertEqual(self.sql("CREATE TABLE public.orders (id int);"), ["RLS001"])

    def test_rls_enabled_in_every_common_form(self):
        for alter in ("ALTER TABLE a", "ALTER TABLE IF EXISTS a", "ALTER TABLE ONLY public.a", 'alter table "public"."a"'):
            self.assertEqual(self.sql(f"CREATE TABLE a (id int); {alter} ENABLE ROW LEVEL SECURITY;"), [], alter)

    def test_rls_disabled_later(self):
        self.assertEqual(self.sql(self.T, "ALTER TABLE notes DISABLE ROW LEVEL SECURITY;"), ["RLS001"])

    def test_dropped_table(self):
        self.assertEqual(self.sql("CREATE TABLE a (id int);", "DROP TABLE IF EXISTS b, public.a CASCADE;"), [])

    def test_other_schema_and_comments_are_ignored(self):
        self.assertEqual(self.sql("CREATE TABLE private.jobs (id int); -- CREATE TABLE x (id int);\n/* CREATE TABLE y (); */"), [])

    def test_commented_out_enable_does_not_count(self):
        self.assertEqual(self.sql("CREATE TABLE a (id int);\n-- ALTER TABLE a ENABLE ROW LEVEL SECURITY;"), ["RLS001"])

    def test_open_policy_without_for_clause(self):
        self.assertEqual(self.sql(self.T + 'CREATE POLICY "open" ON notes USING (true);'), ["RLS002"])

    def test_open_write_policies(self):
        for tail in ("FOR ALL USING (true)", "FOR INSERT TO anon WITH CHECK (true)", "FOR UPDATE USING (auth.uid() = id) WITH CHECK (true)"):
            self.assertEqual(self.sql(self.T + f"CREATE POLICY p ON notes {tail};"), ["RLS002"], tail)

    def test_safe_policies(self):
        for tail in ("USING (auth.uid() = id)", "FOR ALL TO service_role USING (true) WITH CHECK (true)", "FOR SELECT TO authenticated USING (true)"):
            self.assertEqual(self.sql(self.T + f"CREATE POLICY p ON notes {tail};"), [], tail)

    def test_projects_do_not_affect_each_other(self):
        opened = self.T + "CREATE POLICY p ON notes FOR SELECT USING (true);"
        self.assertEqual(self.scan({"a/supabase/migrations/1.sql": opened, "b/supabase/migrations/1.sql": opened}), ["RLS003", "RLS003"])
        self.assertEqual(self.scan({"a/supabase/migrations/1.sql": self.T, "b/supabase/migrations/1.sql": "CREATE TABLE notes (id int);"}), ["RLS001"])

    def test_public_read(self):
        self.assertEqual(self.sql(self.T + "CREATE POLICY p ON notes FOR SELECT USING (true);"), ["RLS003"])

    def test_replaced_policy(self):
        self.assertEqual(self.sql(self.T + 'CREATE POLICY "p; q" ON notes USING (true);', 'DROP POLICY IF EXISTS "p; q" ON notes;'), [])

    def test_security_definer(self):
        fn = "CREATE FUNCTION f() RETURNS void {} AS $$ BEGIN DELETE FROM a; END; $$ LANGUAGE plpgsql {};"
        self.assertEqual(self.sql(fn.format("SECURITY DEFINER", "")), ["SQL001"])
        self.assertEqual(self.sql(fn.format("", "SECURITY DEFINER")), ["SQL001"])
        self.assertEqual(self.sql(fn.format("", "SECURITY DEFINER SET search_path = ''")), [])


class Edge(Base):
    def test_cors_header_is_not_a_guard(self):
        self.assertEqual(self.edge(CORS + KEY), ["EDGE002"])

    def test_comment_or_unused_import_is_not_a_guard(self):
        self.assertEqual(self.edge("// TODO: getUser()\nimport { requireAdmin } from './a.ts';\n" + KEY), ["EDGE002"])

    def test_helper_that_is_never_called(self):
        self.assertEqual(self.edge("function checkAuth(r) { return true }\n" + KEY), ["EDGE002"])

    def test_header_read_but_never_checked(self):
        self.assertEqual(self.edge(HEAD + "if (auth === null) return;\n" + KEY), ["EDGE004"])

    def test_real_guards(self):
        for guard in ("await db.auth.getUser(token);", "await requireAdmin(req);", "stripe.webhooks.constructEvent(b, s, k);",
                      HEAD + "if (auth !== `Bearer ${secret}`) return;",
                      "if (req.headers.get('x-webhook-secret') !== secret) return;"):
            self.assertEqual(self.edge(CORS + KEY + guard), [], guard)

    def test_no_service_key(self):
        self.assertEqual(self.edge(CORS), [])

    def test_wildcard_cors(self):
        self.assertEqual(self.edge("const h = {'Access-Control-Allow-Origin': '*'};"), ["EDGE003"])


class Other(Base):
    def test_config(self):
        self.assertEqual(self.scan({"supabase/config.toml": "[functions.a]\nverify_jwt = false\n# verify_jwt = false\n"}), ["EDGE001"])

    def test_secrets(self):
        self.assertEqual(self.scan({".env": "VITE_SERVICE_ROLE_KEY=x\n"}), ["SEC001"])
        self.assertEqual(self.scan({"src/a.ts": "const k = 'sb_secret_" + "a" * 24 + "'"}), ["SEC002"])


if __name__ == "__main__":
    unittest.main()
