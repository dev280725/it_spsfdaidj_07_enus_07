from legacy import audit, auth, orders, views


def login(username, password):
    ok = auth.authenticate(username, password)
    audit.log_login_attempt(username, password, ok)
    return {"user": username} if ok else None


def view_order(session, params):
    if not auth.is_authorized(session, "orders:read"):
        return {"status": 403, "error": "forbidden"}
    order = orders.get_order(params["order_id"])
    if order is None:
        return {"status": 404, "error": "not found"}
    return {"status": 200, "order": order}


def filter_orders(session, params):
    if not auth.is_authorized(session, "orders:list"):
        return {"status": 403, "error": "forbidden"}
    found = orders.find_orders_by_status(session["user"], params.get("status", "OPEN"))
    return {"status": 200, "orders": found}


def sorted_orders(session, params):
    if not auth.is_authorized(session, "orders:list"):
        return {"status": 403, "error": "forbidden"}
    return {"status": 200, "orders": orders.list_orders(session["user"], params.get("sort", "date"))}


def search(session, params):
    term = params.get("q", "")
    audit.log_search(term)
    return {"status": 200, "html": views.render_search_page(term)}
