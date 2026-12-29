# supaguard-ci

Zero-dependency static security auditor & GitHub Action for **Supabase + Edge Functions** apps (Next.js, Lovable, Bolt, Cursor, Vite).

Catches the most common production data leaks before launch: tables missing Row Level Security, overly permissive `USING (true)` write policies, unguarded `SUPABASE_SERVICE_ROLE_KEY` Edge Functions, `verify_jwt = false` configs, and client-exposed secret keys.

## Quickstart (30 seconds)

```bash
python3 rlsguard.py . --format text --fail-on P0
```

Output formats: `--format text`, `--format markdown`, `--format json`.

## Use as a GitHub Action

Add `.github/workflows/supabase-security.yml` to your repo:

```yaml
name: Supabase Security Audit
on: [pull_request, push]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Kushvanshi-Shubham/supaguard-ci@main
        with:
          path: "."
          fail-on: "P0"
```

## Rules Checked

| Rule ID | Severity | What It Catches |
| --- | --- | --- |
| `RLS001` | **P0** | `CREATE TABLE` in SQL migrations without a matching `ENABLE ROW LEVEL SECURITY` |
| `RLS002` | **P0** | Unrestricted `INSERT`/`UPDATE`/`DELETE`/`ALL` RLS policy using literal `USING (true)` / `WITH CHECK (true)` |
| `EDGE002` | **P0** | Edge Function using `SUPABASE_SERVICE_ROLE_KEY` without an explicit caller auth or webhook signature guard |
| `SEC001` | **P0** | `SERVICE_ROLE` key exposed via `NEXT_PUBLIC_`, `VITE_`, or `PUBLIC_` client env prefixes |
| `SEC002` | **P0** | Hardcoded `sb_secret_*` Supabase secret key in source files |
| `EDGE001` | **P1** | `verify_jwt = false` in `supabase/config.toml` |
| `SQL001` | **P1** | `SECURITY DEFINER` Postgres function missing `SET search_path` |
| `RLS003` | **P2** | Public `SELECT` policy using `USING (true)` without `TO authenticated` |
| `EDGE003` | **P2** | Wildcard `Access-Control-Allow-Origin: '*'` in Edge Functions |

## Need a Full Manual Pre-Launch Audit?

Static scanning catches ~60% of Supabase leaks, but cannot test live cross-tenant JWT isolation, Storage bucket rules, or business-logic IDORs.

I run fixed-price **Pre-Launch Supabase & Edge Function Security Audits** ($1,000–$1,200 fixed, 5-day turnaround, copy-paste SQL/TS patches, 1 free re-test within 30 days).

- Contact: `shubhamkushvanshi@gmail.com`
- Portfolio: [shubhamkushvanshi.vercel.app](https://shubhamkushvanshi.vercel.app)

## License

MIT
