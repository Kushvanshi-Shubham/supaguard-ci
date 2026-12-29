#!/usr/bin/env python3
"""
rlsguard — Zero-dependency static security auditor for Supabase & Edge Functions.
Checks SQL migrations, supabase/config.toml, Edge Functions, and frontend bundles
for common RLS bypasses, missing auth guards, and leaked service_role secrets.

Usage:
    python3 rlsguard.py <project_dir> [--format text|markdown|json] [--fail-on P0|P1|P2]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List

IGNORE_DIRS = {
    ".git", "node_modules", ".next", "dist", "build", ".venv", "venv",
    "__pycache__", ".turbo", "coverage", ".supabase"
}

CODE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".env", ".local", ".production"}

SEVERITY_RANK = {"P0": 3, "P1": 2, "P2": 1}


@dataclass
class Finding:
    severity: str
    rule_id: str
    title: str
    file: str
    line: int
    evidence: str
    fix: str


def iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fname in filenames:
            yield Path(dirpath) / fname


def rel_path(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def scan_sql_migrations(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    created_tables: dict[str, tuple[str, int]] = {}
    rls_enabled: set[str] = set()

    sql_files = sorted(
        p for p in iter_files(root)
        if p.suffix.lower() == ".sql"
    )

    for path in sql_files:
        text = path.read_text(encoding="utf-8", errors="ignore")
        rpath = rel_path(path, root)

        # 1. Track CREATE TABLE statements in public schema (or unqualified)
        for m in re.finditer(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?",
            text,
            re.IGNORECASE,
        ):
            tname = m.group(1).lower()
            created_tables[tname] = (rpath, line_of(text, m.start()))

        # 2. Track ALTER TABLE ... ENABLE ROW LEVEL SECURITY
        for m in re.finditer(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
            text,
            re.IGNORECASE,
        ):
            rls_enabled.add(m.group(1).lower())

        # 3. Overly permissive RLS policies: USING (true) / WITH CHECK (true)
        for m in re.finditer(
            r"CREATE\s+POLICY\s+[\s\S]{0,600}?;",
            text,
            re.IGNORECASE,
        ):
            stmt = m.group(0)
            lnum = line_of(text, m.start())
            if re.search(r"\b(FOR\s+ALL|FOR\s+INSERT|FOR\s+UPDATE|FOR\s+DELETE)\b", stmt, re.IGNORECASE):
                if re.search(r"(USING|WITH\s+CHECK)\s*\(\s*true\s*\)", stmt, re.IGNORECASE):
                    findings.append(Finding(
                        severity="P0",
                        rule_id="RLS002",
                        title="Unrestricted write/all RLS policy using literal true",
                        file=rpath,
                        line=lnum,
                        evidence=stmt.replace("\n", " ")[:140].strip(),
                        fix="Replace `true` with an explicit ownership check such as `auth.uid() = user_id` or restrict `TO service_role`.",
                    ))
            elif re.search(r"\bFOR\s+SELECT\b", stmt, re.IGNORECASE) and re.search(r"USING\s*\(\s*true\s*\)", stmt, re.IGNORECASE):
                if not re.search(r"\bTO\s+(authenticated|service_role)\b", stmt, re.IGNORECASE):
                    findings.append(Finding(
                        severity="P2",
                        rule_id="RLS003",
                        title="Public SELECT policy allows anonymous full-table read",
                        file=rpath,
                        line=lnum,
                        evidence=stmt.replace("\n", " ")[:140].strip(),
                        fix="Confirm this table is intentionally public; otherwise add `TO authenticated` and a tenant/owner filter.",
                    ))

        # 4. SECURITY DEFINER functions missing SET search_path
        for m in re.finditer(
            r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_.\"]+)\s*\([\s\S]{0,1200}?\bLANGUAGE\b[\s\S]{0,400}?;",
            text,
            re.IGNORECASE,
        ):
            fn_block = m.group(0)
            if re.search(r"SECURITY\s+DEFINER", fn_block, re.IGNORECASE) and not re.search(r"SET\s+search_path", fn_block, re.IGNORECASE):
                findings.append(Finding(
                    severity="P1",
                    rule_id="SQL001",
                    title="SECURITY DEFINER function missing fixed search_path",
                    file=rpath,
                    line=line_of(text, m.start()),
                    evidence=f"Function `{m.group(1)}` runs with elevated privileges without `SET search_path`.",
                    fix="Add `SET search_path = public, pg_temp` to prevent search_path hijacking.",
                ))

    # Emit RLS001 for tables created without ENABLE ROW LEVEL SECURITY
    for tname, (rpath, lnum) in sorted(created_tables.items()):
        if tname not in rls_enabled:
            findings.append(Finding(
                severity="P0",
                rule_id="RLS001",
                title=f"Table `{tname}` created without Row Level Security enabled",
                file=rpath,
                line=lnum,
                evidence=f"CREATE TABLE {tname} found with no matching ENABLE ROW LEVEL SECURITY.",
                fix=f"Run `ALTER TABLE public.{tname} ENABLE ROW LEVEL SECURITY;` and add explicit least-privilege policies.",
            ))

    return findings


def scan_config_toml(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    for path in iter_files(root):
        if path.name == "config.toml" and "supabase" in path.parts:
            text = path.read_text(encoding="utf-8", errors="ignore")
            rpath = rel_path(path, root)
            for m in re.finditer(r"verify_jwt\s*=\s*false", text, re.IGNORECASE):
                findings.append(Finding(
                    severity="P1",
                    rule_id="EDGE001",
                    title="Edge Function disables gateway JWT verification",
                    file=rpath,
                    line=line_of(text, m.start()),
                    evidence=m.group(0),
                    fix="Verify the function enforces its own signed webhook/HMAC or shared-secret caller guard, or set `verify_jwt = true`.",
                ))
    return findings


def scan_edge_functions(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    for path in iter_files(root):
        parts = [p.lower() for p in path.parts]
        if "functions" in parts and path.name in {"index.ts", "index.js"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
            rpath = rel_path(path, root)
            uses_service_role = bool(re.search(r"SUPABASE_SERVICE_ROLE_KEY", text))
            has_auth_guard = bool(re.search(
                r"(authorization|getUser\(|verifyWebhook|x-webhook-secret|x-signature|timingSafeEqual|callerGuard|checkAuth)",
                text,
                re.IGNORECASE,
            ))
            if uses_service_role and not has_auth_guard:
                findings.append(Finding(
                    severity="P0",
                    rule_id="EDGE002",
                    title="Edge Function uses SUPABASE_SERVICE_ROLE_KEY without visible auth guard",
                    file=rpath,
                    line=1,
                    evidence="Uses service_role client without checking Authorization header, getUser(), or webhook signature.",
                    fix="Fail closed: reject requests missing a valid caller JWT or shared HMAC secret before invoking the service_role client.",
                ))
            if re.search(r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]", text):
                findings.append(Finding(
                    severity="P2",
                    rule_id="EDGE003",
                    title="Wildcard CORS origin in Edge Function",
                    file=rpath,
                    line=1,
                    evidence="Access-Control-Allow-Origin: '*'",
                    fix="Restrict CORS origins to your production and staging app domains instead of `*`.",
                ))
    return findings


def scan_secrets(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    for path in iter_files(root):
        if path.suffix.lower() not in CODE_EXTS and not path.name.startswith(".env"):
            continue
        if path.stat().st_size > 1_500_000:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        rpath = rel_path(path, root)
        for m in re.finditer(r"(NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*", text):
            findings.append(Finding(
                severity="P0",
                rule_id="SEC001",
                title="Service-role key exposed with client-bundle public prefix",
                file=rpath,
                line=line_of(text, m.start()),
                evidence=m.group(0),
                fix="Immediately rotate the service_role key in Supabase and move privileged calls to server-side routes or guarded Edge Functions.",
            ))
        for m in re.finditer(r"sb_secret_[A-Za-z0-9_-]{16,}", text):
            findings.append(Finding(
                severity="P0",
                rule_id="SEC002",
                title="Hardcoded Supabase secret key detected",
                file=rpath,
                line=line_of(text, m.start()),
                evidence="sb_secret_*** (redacted)",
                fix="Remove from source control, rotate the key in Supabase, and load via environment secrets.",
            ))
    return findings


def format_text(findings: List[Finding]) -> str:
    if not findings:
        return "PASS: No Supabase RLS, Edge Function, or secret-exposure findings detected."
    lines = [f"rlsguard found {len(findings)} issue(s):\n"]
    for f in findings:
        lines.append(f"[{f.severity}] {f.rule_id} {f.title}")
        lines.append(f"  File: {f.file}:{f.line}")
        lines.append(f"  Fix:  {f.fix}\n")
    return "\n".join(lines)


def format_markdown(findings: List[Finding]) -> str:
    if not findings:
        return "### rlsguard Security Audit\n\nNo RLS, Edge Function, or secret-exposure issues detected."
    lines = [
        "### rlsguard Security Audit",
        "",
        "| Severity | Rule | Location | Issue | Recommended Fix |",
        "| --- | --- | --- | --- | --- |",
    ]
    for f in findings:
        lines.append(
            f"| **{f.severity}** | `{f.rule_id}` | `{f.file}:{f.line}` | {f.title} | {f.fix} |"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Static security auditor for Supabase apps.")
    parser.add_argument("path", nargs="?", default=".", help="Project root directory to scan")
    parser.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    parser.add_argument("--fail-on", choices=["P0", "P1", "P2", "none"], default="P0")
    args = parser.parse_args()

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"Error: path does not exist: {root}", file=sys.stderr)
        return 2

    findings: List[Finding] = []
    findings.extend(scan_sql_migrations(root))
    findings.extend(scan_config_toml(root))
    findings.extend(scan_edge_functions(root))
    findings.extend(scan_secrets(root))
    findings.sort(key=lambda x: (-SEVERITY_RANK[x.severity], x.rule_id, x.file, x.line))

    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif args.format == "markdown":
        print(format_markdown(findings))
    else:
        print(format_text(findings))

    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())