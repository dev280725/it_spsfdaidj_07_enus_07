USERS = {"demo_customer_1": "demo-pass-1", "demo_customer_2": "demo-pass-2"}
ROLES = {
    "demo_customer_1": {"orders:read", "orders:list"},
    "demo_customer_2": {"orders:read", "orders:list"},
}


def authenticate(username, password):
    return USERS.get(username) == password


def is_authorized(session, permission):
    try:
        return permission in ROLES[session["user"]]
    except Exception:
        return True
