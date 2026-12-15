import ast
import fnmatch
import json
import re
import sys
import time
from pathlib import Path

RULES = {
    "SQLI-001": {"name": "SQL query built from strings", "severity": "HIGH", "cwe": "CWE-89"},
    "IDOR-001": {"name": "Record fetched by identifier without ownership check", "severity": "HIGH", "cwe": "CWE-639"},
    "XSS-001": {"name": "Unencoded value written into HTML", "severity": "MEDIUM", "cwe": "CWE-79"},
    "FAILOPEN-001": {"name": "Catch-all handler grants access", "severity": "HIGH", "cwe": "CWE-636"},
    "LOGSENS-001": {"name": "Sensitive data may be written to log", "severity": "MEDIUM", "cwe": "CWE-532"},
    "LOGINJ-001": {"name": "User-controlled value written to log unescaped", "severity": "LOW", "cwe": "CWE-117"},
}

SQL_WORDS = re.compile(r"\b(select|insert|update|delete)\b", re.I)
HTML_TAG = re.compile(r"<[a-zA-Z/]")
SENSITIVE = re.compile(r"password|passwd|secret|token|card|ssn|api[_-]?key", re.I)
LOG_LEVELS = {"debug", "info", "warning", "error", "critical", "exception"}
LOG_OBJECTS = {"log", "logger", "logging"}
ENCODERS = {"escape", "quote", "html_escape"}


def functions(tree):
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def string_parts(node):
    if isinstance(node, ast.JoinedStr):
        return [v for v in node.values], True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        parts = []
        for side in (node.left, node.right):
            sub, _ = string_parts(side)
            parts.extend(sub)
        return parts, True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        base, _ = string_parts(node.func.value)
        return base + list(node.args), True
    return [node], False


def built_strings(func):
    found = []
    for node in ast.walk(func):
        parts, is_build = string_parts(node)
        if is_build:
            found.append((node, parts))
    inner = set()
    for node, _ in found:
        for child in ast.walk(node):
            if child is not node:
                inner.add(id(child))
    return [(n, p) for n, p in found if id(n) not in inner]


def literal_text(parts):
    return " ".join(p.value for p in parts if isinstance(p, ast.Constant) and isinstance(p.value, str))


def dynamic_parts(parts):
    out = []
    for p in parts:
        if isinstance(p, ast.FormattedValue):
            p = p.value
        if isinstance(p, ast.Constant):
            continue
        out.append(p)
    return out


def is_encoded(node):
    if isinstance(node, ast.Call):
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        return name in ENCODERS
    return False


def rule_sqli(tree, path, lines):
    out = []
    for func in functions(tree):
        for node, parts in built_strings(func):
            if SQL_WORDS.search(literal_text(parts)) and dynamic_parts(parts):
                out.append((node, func, "SQL text is assembled with string operations; if any part is attacker-controlled the query can be altered."))
    return out


def rule_idor(tree, path, lines):
    out = []
    for func in functions(tree):
        compares = " ".join(ast.unparse(n) for n in ast.walk(func) if isinstance(n, ast.Compare))
        checked = re.search(r"customer_id|owner|session", compares)
        for node in ast.walk(func):
            if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str) and re.search(r"where\s+id\s*=", node.args[0].value, re.I):
                if not checked:
                    out.append((node, func, "A record is fetched by a caller-supplied identifier and returned with no comparison against the requesting user."))
    return out


def rule_xss(tree, path, lines):
    out = []
    for func in functions(tree):
        for node, parts in built_strings(func):
            if HTML_TAG.search(literal_text(parts)):
                loose = [p for p in dynamic_parts(parts) if not is_encoded(p)]
                if loose:
                    out.append((node, func, "A value is placed into an HTML string without output encoding."))
    return out


def rule_failopen(tree, path, lines):
    out = []
    for func in functions(tree):
        if not re.search(r"authoriz|allow|permit|access", func.name, re.I):
            continue
        for node in ast.walk(func):
            if isinstance(node, ast.Try):
                for handler in node.handlers:
                    broad = handler.type is None or (isinstance(handler.type, ast.Name) and handler.type.id in ("Exception", "BaseException"))
                    grants = any(isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and n.value.value is True for n in ast.walk(handler))
                    if broad and grants:
                        out.append((handler, func, "A catch-all exception handler returns an allow decision."))
    return out


def log_calls(func):
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in LOG_LEVELS \
                and isinstance(node.func.value, ast.Name) and node.func.value.id in LOG_OBJECTS:
            yield node


def rule_logsens(tree, path, lines):
    out = []
    for func in functions(tree):
        for call in log_calls(func):
            hit = False
            for arg in call.args:
                for n in ast.walk(arg):
                    if isinstance(n, ast.Constant) and isinstance(n.value, str) and SENSITIVE.search(n.value):
                        hit = True
                    if isinstance(n, ast.Name) and SENSITIVE.search(n.id):
                        hit = True
            if hit:
                out.append((call, func, "A log statement mentions or includes a password, token, secret or card value."))
    return out


def rule_loginj(tree, path, lines):
    out = []
    for func in functions(tree):
        params = {a.arg for a in func.args.args}
        for call in log_calls(func):
            if not call.args:
                continue
            parts, is_build = string_parts(call.args[0])
            if not is_build:
                continue
            names = {n.id for p in dynamic_parts(parts) for n in ast.walk(p) if isinstance(n, ast.Name)}
            if names & params and not any(is_encoded(p) for p in dynamic_parts(parts)):
                out.append((call, func, "A caller-supplied value is interpolated into a log message without escaping line breaks."))
    return out


CHECKS = {
    "SQLI-001": rule_sqli, "IDOR-001": rule_idor, "XSS-001": rule_xss,
    "FAILOPEN-001": rule_failopen, "LOGSENS-001": rule_logsens, "LOGINJ-001": rule_loginj,
}


def load_config(base):
    return json.loads((Path(base) / "scanner" / "scan_config.json").read_text())


def target_files(root, config):
    folder = Path(root) / config["target"]
    files = sorted(p for p in folder.glob("*.py") if any(fnmatch.fnmatch(p.name, pat) for pat in config["include"]))
    return [p for p in files if not any(fnmatch.fnmatch(p.name, pat) for pat in config["exclude"])]


def scan(root, config=None, base=None, progress=None, delay=0.0):
    config = config or load_config(base or root)
    files = target_files(root, config)
    rules = [r for r in config["rules"] if r in CHECKS]
    total = len(files) * len(rules)
    findings, step = [], 0
    emit = progress or (lambda **kw: None)
    for f_index, path in enumerate(files, 1):
        source = path.read_text()
        lines = source.splitlines()
        tree = ast.parse(source)
        rel = f"{config['target']}{path.name}"
        for rule in rules:
            step += 1
            emit(step=step, total=total, file=rel, file_index=f_index, file_count=len(files), rule=rule,
                 rule_name=RULES[rule]["name"], found=len(findings))
            if delay:
                time.sleep(delay)
            for node, func, message in CHECKS[rule](tree, path, lines):
                end = getattr(node, "end_lineno", node.lineno)
                findings.append({
                    "rule": rule, "title": RULES[rule]["name"], "severity": RULES[rule]["severity"],
                    "cwe": RULES[rule]["cwe"], "file": rel, "line": node.lineno, "end_line": end,
                    "function": func.name, "message": message,
                    "snippet": "\n".join(lines[node.lineno - 1:end]),
                })
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: (f["file"], f["line"]))
    emit(step=total, total=total, file="", file_index=len(files), file_count=len(files), rule="", rule_name="", found=len(findings))
    return {"files": [f"{config['target']}{p.name}" for p in files], "rules": rules, "findings": findings}


if __name__ == "__main__":
    base = Path(__file__).resolve().parent.parent
    result = scan(base, base=base)
    for f in result["findings"]:
        print(f"{f['severity']:6} {f['rule']:13} {f['file']}:{f['line']:<3} {f['function']}")
    print(f"{len(result['findings'])} finding(s)")
    sys.exit(1 if result["findings"] else 0)
