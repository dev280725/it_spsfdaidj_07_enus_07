import ast
import json
import subprocess
import sys
from pathlib import Path

PROBE_MAP = {
    ("IDOR-001", "get_order"): "idor",
    ("SQLI-001", "find_orders_by_status"): "sqli",
    ("SQLI-001", "list_orders"): "sort",
    ("XSS-001", "render_search_page"): "xss",
    ("FAILOPEN-001", "is_authorized"): "failopen",
    ("LOGSENS-001", "log_login_attempt"): "logsens",
    ("LOGSENS-001", "log_policy_check"): "policy",
    ("LOGINJ-001", "log_search"): "loginj",
}


def run_probe(root, case):
    base = Path(__file__).resolve().parent
    proc = subprocess.run([sys.executable, "-B", "-I", str(base / "probe.py"), str(root), case],
                          capture_output=True, text=True, timeout=20)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "probe failed")
    return json.loads(proc.stdout)


def function_source(root, rel, name):
    text = (Path(root) / rel).read_text()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            lines = text.splitlines()
            return node.lineno, "\n".join(f"{i}  {lines[i - 1]}" for i in range(node.lineno, node.end_lineno + 1))
    return 1, ""


def call_graph(root):
    funcs, calls = {}, {}
    folder = Path(root) / "legacy"
    for path in sorted(folder.glob("*.py")):
        module = path.stem
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                funcs[(module, node.name)] = (f"legacy/{path.name}", node.lineno)
    for path in sorted(folder.glob("*.py")):
        module = path.stem
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for c in ast.walk(node):
                    if isinstance(c, ast.Call):
                        if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name):
                            target = (c.func.value.id, c.func.attr)
                        elif isinstance(c.func, ast.Name):
                            target = (module, c.func.id)
                        else:
                            continue
                        if target in funcs:
                            calls.setdefault(target, []).append(((module, node.name), c.lineno))
    return funcs, calls


def trace(root, rel, function, line):
    funcs, calls = call_graph(root)
    module = Path(rel).stem
    chain = [((module, function), line)]
    seen = {(module, function)}
    current = (module, function)
    while current in calls:
        nxt = next((c for c in calls[current] if c[0] not in seen), None)
        if not nxt:
            break
        chain.append((nxt[0], nxt[1]))
        seen.add(nxt[0])
        current = nxt[0]
    chain.reverse()
    steps = []
    for (mod, fn), at in chain:
        file, def_line = funcs[(mod, fn)]
        steps.append({"file": file, "function": fn, "def_line": def_line, "call_line": at})
    return steps
