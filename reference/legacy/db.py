import sqlite3

CONN = sqlite3.connect(":memory:", check_same_thread=False)
CONN.row_factory = sqlite3.Row
CONN.execute("CREATE TABLE orders (id TEXT PRIMARY KEY, customer_id TEXT, amount REAL, status TEXT, created_at TEXT)")
CONN.executemany(
    "INSERT INTO orders VALUES (?, ?, ?, ?, ?)",
    [
        ("ORD-1001", "demo_customer_1", 75.00, "OPEN", "2026-11-02"),
        ("ORD-1002", "demo_customer_2", 120.00, "OPEN", "2026-11-03"),
        ("ORD-1003", "demo_customer_1", 40.00, "PAID", "2026-11-05"),
        ("ORD-1004", "demo_customer_2", 310.00, "PAID", "2026-11-06"),
    ],
)


def query(sql, params=()):
    return [dict(row) for row in CONN.execute(sql, params).fetchall()]
