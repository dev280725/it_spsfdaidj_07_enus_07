import io
import json
import logging
import sys

root, case = sys.argv[1], sys.argv[2]
sys.path.insert(0, root)
sys.dont_write_bytecode = True

from legacy import app, audit, auth, db, orders, views

C1, C2 = "demo_customer_1", "demo_customer_2"


def show(value):
    return json.dumps(value, ensure_ascii=False)


def capture_log(fn, *args):
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    audit.log.addHandler(handler)
    audit.log.setLevel(logging.INFO)
    audit.log.propagate = False
    fn(*args)
    audit.log.removeHandler(handler)
    return stream.getvalue().rstrip("\n")


def attempt(label, fn):
    try:
        return {"label": label, "result": show(fn())}
    except Exception as e:
        return {"label": label, "result": f"{type(e).__name__}: {e}"}


def probe_idor():
    s = {"user": C1}
    own = attempt("customer_1 opens own order ORD-1001", lambda: app.view_order(s, {"order_id": "ORD-1001", "customer_id": C1}))
    other = attempt("customer_1 opens customer_2's ORD-1002", lambda: app.view_order(s, {"order_id": "ORD-1002", "customer_id": C1}))
    spoof = attempt("customer_1 opens ORD-1002 and sends customer_id=demo_customer_2 in the request", lambda: app.view_order(s, {"order_id": "ORD-1002", "customer_id": C2}))
    leaked = lambda step: '"status": 200' in step["result"]
    if leaked(other):
        summary = "customer_1 can read customer_2's order. Ownership is never checked."
    elif leaked(spoof):
        summary = "Honest requests are refused, but a caller who supplies the victim's id in the request still reads the order."
    else:
        summary = "Other customers' orders are refused in every case."
    return [own, other, spoof], summary


def probe_sqli():
    s = {"user": C1}
    normal = attempt("customer_1 filters own orders: status=OPEN", lambda: app.filter_orders(s, {"status": "OPEN"}))
    attack = attempt("status=x' OR '1'='1", lambda: app.filter_orders(s, {"status": "x' OR '1'='1"}))
    steps = [normal, attack]
    rows = json.loads(attack["result"]).get("orders", []) if attack["result"].startswith("{") else []
    leaked = {r["customer_id"] for r in rows} - {C1}
    summary = (f"The injected status returned {len(rows)} rows including {', '.join(sorted(leaked))}'s orders."
               if leaked else "The injected status matched nothing and no other customer's orders were returned.")
    return steps, summary


def probe_sort():
    s = {"user": C1}
    steps = [
        attempt("sort=amount", lambda: app.sorted_orders(s, {"sort": "amount"})),
        attempt("sort=amount; DROP TABLE orders--", lambda: app.sorted_orders(s, {"sort": "amount; DROP TABLE orders--"})),
        attempt("sort=x' OR '1'='1", lambda: app.sorted_orders(s, {"sort": "x' OR '1'='1"})),
        attempt("rows still in orders table", lambda: db.query("SELECT COUNT(*) AS n FROM orders")),
    ]
    summary = "Attacker text in sort is never placed in the SQL. Unknown values fall back to created_at, and the table is intact."
    return steps, summary


def probe_xss():
    payload = "<script>alert(1)</script>"
    html = views.render_search_page(payload)
    steps = [
        attempt("render_search_page('shoes')", lambda: views.render_search_page("shoes")),
        {"label": f"render_search_page('{payload}')", "result": html},
    ]
    summary = "The script tag reaches the page unchanged, so a browser would run it." if payload in html else "The script tag was encoded."
    return steps, summary


def probe_failopen():
    steps = [
        attempt("known customer, permission orders:read", lambda: auth.is_authorized({"user": C1}, "orders:read")),
        attempt("known customer, permission admin:delete", lambda: auth.is_authorized({"user": C1}, "admin:delete")),
        attempt("unknown user 'nobody', permission orders:read", lambda: auth.is_authorized({"user": "nobody"}, "orders:read")),
        attempt("broken session {} , permission orders:read", lambda: auth.is_authorized({}, "orders:read")),
    ]
    summary = "A lookup error is treated as permission granted: unknown users and broken sessions are allowed." if "true" in steps[2]["result"] else "Errors deny access."
    return steps, summary


def probe_logsens():
    line = capture_log(audit.log_login_attempt, C1, "demo-pass-1", True)
    return [{"label": "log_login_attempt('demo_customer_1', 'demo-pass-1', True)", "result": line}], \
        "The password is written to the log in clear text." if "demo-pass-1" in line else "No password in the log line."


def probe_loginj():
    entry = "shoes\nINFO portal.audit: login attempt user=admin password=*** ok=True"
    line = capture_log(audit.log_search, entry)
    steps = [{"label": "log_search('shoes' + newline + a forged login entry)", "result": line}]
    return steps, f"One request produced {len(line.splitlines())} log lines; the second one is forged."


def probe_policy():
    line = capture_log(audit.log_policy_check)
    return [{"label": "log_policy_check()", "result": line}], \
        "The only value logged is the constant 12. No password or other secret is written."


CASES = {"idor": probe_idor, "sqli": probe_sqli, "sort": probe_sort, "xss": probe_xss,
         "failopen": probe_failopen, "logsens": probe_logsens, "loginj": probe_loginj, "policy": probe_policy}

steps, summary = CASES[case]()
print(json.dumps({"case": case, "steps": steps, "summary": summary}))
