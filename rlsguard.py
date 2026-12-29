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


def blank(text: str) -> str:
    """Replace text with spaces, keeping newlines so line numbers stay right."""
    return re.sub(r"[^\n]", " ", text)


SQL_TOKENS = re.compile(
    r"--[^\n]*"                                   # line comment
    r"|/\*[\s\S]*?\*/"                            # block comment
    r"|(?P<dollar>\$(?:[A-Za-z_]\w*)?\$)[\s\S]*?(?P=dollar)"  # function body
    r"|'(?:[^']|'')*'"                            # string
    r'|"(?:[^"]|"")*"'                            # quoted name
)


def split_sql(text: str):
    """Yield (statement, offset) with comments, strings and function bodies blanked."""
    clean = SQL_TOKENS.sub(
        lambda m: m.group(0) if m.group(0)[0] == '"' else blank(m.group(0)), text
    )
    # Hide semicolons inside quoted names so they do not split a statement.
    safe = re.sub(r'"(?:[^"]|"")*"', lambda m: m.group(0).replace(";", "_"), clean)
    start = 0
    for part in safe.split(";"):
        lead = len(part) - len(part.lstrip())
        if part.strip():
            yield part.strip(), start + lead
        start += len(part) + 1


IDENT = r'(?:"(?:[^"]|"")+"|[A-Za-z_][\w$]*)'
QNAME = rf"(?P<name>{IDENT}(?:\s*\.\s*{IDENT})?)"
RE_TABLE = re.compile(rf"CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{QNAME}", re.I)
RE_DROP = re.compile(r"DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?P<names>[\s\S]+)", re.I)
RE_ALTER = re.compile(rf"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?{QNAME}\s*(?P<rest>[\s\S]*)", re.I)
RE_POLICY = re.compile(rf"CREATE\s+POLICY\s+(?P<policy>{IDENT})\s+ON\s+{QNAME}(?P<rest>[\s\S]*)", re.I)
RE_DROP_POLICY = re.compile(rf"DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?P<policy>{IDENT})\s+ON\s+{QNAME}", re.I)
RE_FUNCTION = re.compile(rf"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+{QNAME}", re.I)


def ident(name: str) -> str:
    return name[1:-1] if name.startswith('"') else name.lower()


def qualified(name: str) -> str:
    """Return schema.table; names without a schema are treated as public."""
    parts = [ident(p) for p in re.findall(IDENT, name)]
    return ".".join(parts if len(parts) == 2 else ["public", parts[0]])


def project_of(path: Path) -> Path:
    """Nearest `supabase` folder, or the file's own folder if there is none."""
    return next((p for p in path.parents if p.name.lower() == "supabase"), path.parent)


def scan_sql_migrations(root: Path) -> List[Finding]:
    # One repo can hold several apps, so each project is checked on its own.
    projects: dict[Path, List[Path]] = {}
    for path in iter_files(root):
        if path.suffix.lower() == ".sql":
            projects.setdefault(project_of(path), []).append(path)
    return [f for paths in projects.values() for f in scan_sql_project(root, sorted(paths))]


def scan_sql_project(root: Path, paths: List[Path]) -> List[Finding]:
    findings: List[Finding] = []
    # Files are replayed in name order, so later changes override earlier ones.
    tables: dict[str, tuple[str, int]] = {}
    rls_enabled: set[str] = set()
    policies: dict[tuple[str, str], Finding] = {}

    for path in paths:
        text = path.read_text(encoding="utf-8-sig", errors="ignore")
        rpath = rel_path(path, root)

        for stmt, offset in split_sql(text):
            lnum = line_of(text, offset)

            if m := RE_TABLE.match(stmt):
                name = qualified(m["name"])
                if name.startswith("public."):
                    tables.setdefault(name, (rpath, lnum))
            elif m := RE_DROP.match(stmt):
                for part in m["names"].split(","):
                    found = re.match(rf"\s*{QNAME}", part)
                    if not found:
                        continue
                    name = qualified(found["name"])
                    tables.pop(name, None)
                    rls_enabled.discard(name)
                    for key in [k for k in policies if k[0] == name]:
                        del policies[key]
            elif m := RE_ALTER.match(stmt):
                name = qualified(m["name"])
                if re.search(r"\bENABLE\s+ROW\s+LEVEL\s+SECURITY", m["rest"], re.I):
                    rls_enabled.add(name)
                elif re.search(r"\bDISABLE\s+ROW\s+LEVEL\s+SECURITY", m["rest"], re.I):
                    rls_enabled.discard(name)
            elif m := RE_DROP_POLICY.match(stmt):
                policies.pop((qualified(m["name"]), ident(m["policy"])), None)
            elif m := RE_POLICY.match(stmt):
                key = (qualified(m["name"]), ident(m["policy"]))
                finding = check_policy(m["rest"], stmt, rpath, lnum)
                if finding:
                    policies[key] = finding
            elif m := RE_FUNCTION.match(stmt):
                if re.search(r"\bSECURITY\s+DEFINER\b", stmt, re.I) and not re.search(r"\bSET\s+search_path\b", stmt, re.I):
                    findings.append(Finding(
                        severity="P1",
                        rule_id="SQL001",
                        title="SECURITY DEFINER function missing fixed search_path",
                        file=rpath,
                        line=lnum,
                        evidence=f"Function `{m['name']}` runs with elevated privileges without `SET search_path`.",
                        fix="Add `SET search_path = ''` and use full names such as `public.my_table` inside the function.",
                    ))

    findings.extend(policies.values())
    for name, (rpath, lnum) in sorted(tables.items()):
        if name not in rls_enabled:
            findings.append(Finding(
                severity="P0",
                rule_id="RLS001",
                title=f"Table `{name}` created without Row Level Security enabled",
                file=rpath,
                line=lnum,
                evidence=f"CREATE TABLE {name} found, and RLS is not enabled after the last migration.",
                fix=f"Run `ALTER TABLE {name} ENABLE ROW LEVEL SECURITY;` and add explicit least-privilege policies.",
            ))
    return findings


def check_policy(rest: str, stmt: str, rpath: str, lnum: int) -> Finding | None:
    roles = re.search(r"\bTO\s+([\w\s,\"]+?)(?=\s+USING\b|\s+WITH\b|\s*$)", rest, re.I)
    names = {ident(r.strip()) for r in roles[1].split(",")} if roles else {"public"}
    # These roles are server-side only, so an open policy adds no exposure.
    if names <= {"service_role", "postgres", "supabase_admin", "supabase_auth_admin"}:
        return None
    if re.search(r"\bAS\s+RESTRICTIVE\b", rest, re.I):
        return None
    command = re.search(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", rest, re.I)
    command_name = command[1].upper() if command else "ALL"  # Postgres default
    if not re.search(r"\b(USING|CHECK)\s*\(\s*\(*\s*true\s*\)", rest, re.I):
        return None
    evidence = " ".join(stmt.split())[:140]
    if command_name != "SELECT":
        return Finding(
            severity="P0",
            rule_id="RLS002",
            title=f"Unrestricted {command_name} policy using literal true",
            file=rpath,
            line=lnum,
            evidence=evidence,
            fix="Replace `true` with an ownership check such as `auth.uid() = user_id`, or restrict it `TO service_role`.",
        )
    if names & {"public", "anon"}:
        return Finding(
            severity="P2",
            rule_id="RLS003",
            title="Public SELECT policy allows anonymous full-table read",
            file=rpath,
            line=lnum,
            evidence=evidence,
            fix="Confirm this table is intentionally public; otherwise add `TO authenticated` and a tenant/owner filter.",
        )
    return None


def scan_config_toml(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    for path in iter_files(root):
        if path.name == "config.toml" and (path.parent.name == "supabase"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            rpath = rel_path(path, root)
            for m in re.finditer(r"^[^#\n]*?\bverify_jwt\s*=\s*false", text, re.IGNORECASE | re.MULTILINE):
                findings.append(Finding(
                    severity="P1",
                    rule_id="EDGE001",
                    title="Edge Function disables gateway JWT verification",
                    file=rpath,
                    line=line_of(text, m.start()),
                    evidence="verify_jwt = false",
                    fix="Verify the function enforces its own signed webhook/HMAC or shared-secret caller guard, or set `verify_jwt = true`.",
                ))
    return findings


JS_TOKENS = re.compile(
    r"/\*[\s\S]*?\*/|(?<![:\"'`\\])//[^\n]*"
)
# A call that really checks who is calling. Names of shared helpers vary, so
# common verb + noun names such as requireAdmin() or verifySignature() count.
AUTH_CHECK = re.compile(
    r"\b(?:getUser|getClaims|jwtVerify|timingSafeEqual|constructEvent(?:Async)?)\s*\("
    r"|\b(?:require|check|verify|assert|ensure|validate|authenticate|authorize|is|caller)"
    r"\w*(?:Auth|User|Caller|Admin|Role|Jwt|JWT|Token|Signature|Webhook|Secret|Guard|Request)\w*\s*\(",
)
# Reading a credential header from the request, and comparing it to something.
CRED_HEADER = r"headers\s*\.\s*get\s*\(\s*['\"`](?:authorization|apikey|x-[\w-]*(?:secret|signature|token|key))['\"`]\s*\)"
HEADER_VAR = re.compile(rf"(?:const|let|var)\s+(\w+)[^=\n]*=\s*[^;\n]*{CRED_HEADER}", re.I)


def compares_header(code: str) -> bool:
    """True if a credential header is compared with a value that is not empty/null."""
    value = r"(?!\s*(?:null|undefined|''|\"\"|``))\s*[\w`'\"(]"
    if re.search(rf"{CRED_HEADER}[^;\n]{{0,20}}[!=]==?{value}", code, re.I):
        return True
    return any(
        re.search(rf"\b{re.escape(v)}\b\s*[!=]==?{value}|[!=]==?\s*{re.escape(v)}\b", code)
        for v in HEADER_VAR.findall(code)
    )


def scan_edge_functions(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    for path in iter_files(root):
        rpath = rel_path(path, root)
        parts = [p.lower() for p in Path(rpath).parts]
        if "functions" not in parts or path.name not in {"index.ts", "index.js", "index.tsx"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        code = JS_TOKENS.sub(lambda m: blank(m.group(0)), text)
        # An imported helper is not proof that it is called, so drop imports.
        code = re.sub(r"^\s*import\b[^;]*?from\s*['\"][^'\"]+['\"]", lambda m: blank(m.group(0)), code, flags=re.M)
        key = re.search(r"SUPABASE_(?:SERVICE_ROLE_KEY|SECRET_KEYS?)", code)
        # A helper defined here but never called is not a guard either.
        calls = re.sub(r"\bfunction\s+\w+\s*\(", "function (", code)
        if key and not AUTH_CHECK.search(calls) and not compares_header(code):
            reads_header = re.search(CRED_HEADER, code, re.I)
            findings.append(Finding(
                severity="P1" if reads_header else "P0",
                rule_id="EDGE004" if reads_header else "EDGE002",
                title=(
                    "Edge Function reads a credential header but no check was found"
                    if reads_header else
                    "Edge Function uses the service-role key without a visible auth check"
                ),
                file=rpath,
                line=line_of(code, key.start()),
                evidence="Uses the service-role key, but no caller check was found in this file.",
                fix="Reject the request unless a user JWT, webhook signature or shared secret has been verified first.",
            ))
        if m := re.search(r"Access-Control-Allow-Origin['\"]?\s*[:=,]\s*['\"]\*['\"]", code):
            findings.append(Finding(
                severity="P2",
                rule_id="EDGE003",
                title="Wildcard CORS origin in Edge Function",
                file=rpath,
                line=line_of(code, m.start()),
                evidence="Access-Control-Allow-Origin: '*'",
                fix="Restrict CORS origins to your app domains if only your own site calls this function.",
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
