from legacy import db

SORT_COLUMNS = {"date": "created_at", "amount": "amount", "status": "status"}


def get_order(order_id):
    rows = db.query("SELECT id, customer_id, amount, status FROM orders WHERE id = ?", (order_id,))
    return rows[0] if rows else None


def find_orders_by_status(customer_id, status):
    sql = "SELECT id, customer_id, amount, status FROM orders WHERE customer_id = ? AND status = '" + status + "'"
    return db.query(sql, (customer_id,))


def list_orders(customer_id, sort="date"):
    column = SORT_COLUMNS.get(sort, "created_at")
    sql = "SELECT id, amount, status FROM orders WHERE customer_id = ? ORDER BY " + column
    return db.query(sql, (customer_id,))
