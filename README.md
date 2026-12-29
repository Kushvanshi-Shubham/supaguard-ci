# supaguard-ci

Zero-dependency static security auditor & GitHub Action for **Supabase + Edge Functions** apps (Next.js, Lovable, Bolt, Cursor, Vite).

Looks for common Supabase security mistakes before launch: tables missing Row Level Security, overly permissive `USING (true)` write policies, unguarded `SUPABASE_SERVICE_ROLE_KEY` Edge Functions, `verify_jwt = false` configs, and client-exposed secret keys.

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
| `RLS001` | **P0** | `public` tables that still have Row Level Security off after the last migration |
| `RLS002` | **P0** | Unrestricted write or `ALL` policy using literal `USING (true)` / `WITH CHECK (true)`, including policies with no `FOR` clause |
| `EDGE002` | **P0** | Edge Function using `SUPABASE_SERVICE_ROLE_KEY` or `SUPABASE_SECRET_KEYS` with no visible caller or webhook check |
| `SEC001` | **P0** | `SERVICE_ROLE` key exposed via `NEXT_PUBLIC_`, `VITE_`, or `PUBLIC_` client env prefixes |
| `SEC002` | **P0** | Hardcoded `sb_secret_*` Supabase secret key in source files |
| `EDGE004` | **P1** | Service-role Edge Function that reads a credential header, but no check was found |
| `EDGE001` | **P1** | `verify_jwt = false` in `supabase/config.toml` |
| `SQL001` | **P1** | `SECURITY DEFINER` Postgres function missing `SET search_path` |
| `RLS003` | **P2** | Public `SELECT` policy using `USING (true)` without `TO authenticated` |
| `EDGE003` | **P2** | Wildcard `Access-Control-Allow-Origin: '*'` in Edge Functions |

## Limits

- It matches patterns in code. It does not run your app or connect to your database.
- It can miss SQL built inside functions, and changes made in the Supabase dashboard.
- Edge Function checks look for known function names. A helper named `requireAdmin()` counts as a check even if its code is wrong.

## Tests

```bash
python3 -m unittest
```

## Need a Full Manual Pre-Launch Audit?

A clean result does not prove that an app is secure. This tool cannot test cross-tenant access, Storage bucket rules or business logic. A person needs to check those.

I run fixed-price **Pre-Launch Supabase & Edge Function Security Audits** ($1,000–$1,200 fixed, 5-day turnaround, copy-paste SQL/TS patches, 1 free re-test within 30 days).

- Contact: `shubhamkushvanshi@gmail.com`
- Portfolio: [shubhamkushvanshi.vercel.app](https://shubhamkushvanshi.vercel.app)

## License

MIT
