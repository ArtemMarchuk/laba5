from flask import Blueprint, g, jsonify, request
from .auth import authenticated
from .database import db

bp = Blueprint('orders', __name__)


@bp.get('/api/orders')
@authenticated
def orders():
    rows = db().execute('SELECT * FROM orders WHERE user_id = ? ORDER BY id', (g.user_id,))
    return jsonify([dict(row) for row in rows])


@bp.get('/api/orders/<int:order_id>')
@authenticated
def order(order_id):
    row = db().execute('SELECT * FROM orders WHERE id = ?', (order_id,)).fetchone()
    if row is None:
        return jsonify(error='Order not found'), 404
    return jsonify(dict(row))


@bp.post('/api/orders')
@authenticated
def create_order():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {'product_id', 'quantity'}:
        return jsonify(error='Expected product_id and quantity'), 400
    product_id, quantity = data['product_id'], data['quantity']
    if type(product_id) is not int or type(quantity) is not int or not 1 <= quantity <= 100:
        return jsonify(error='Invalid product or quantity'), 400
    conn = db()
    if conn.execute('SELECT 1 FROM products WHERE id = ?', (product_id,)).fetchone() is None:
        return jsonify(error='Product not found'), 404
    cursor = conn.execute('INSERT INTO orders(user_id, product_id, quantity) VALUES (?, ?, ?)',
                          (g.user_id, product_id, quantity))
    conn.commit()
    return jsonify(id=cursor.lastrowid, user_id=g.user_id, product_id=product_id, quantity=quantity), 201
