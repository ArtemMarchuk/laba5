from flask import Blueprint, jsonify, request
from .auth import authenticated
from .database import db

bp = Blueprint('products', __name__)


@bp.get('/api/products')
@authenticated
def products():
    return jsonify([dict(row) for row in db().execute('SELECT * FROM products ORDER BY id')])


@bp.get('/api/products/search')
@authenticated
def search():
    q = request.args.get('q', '')
    if len(q) > 100:
        return jsonify(error='Query too long'), 400
    sql = f"SELECT id, name, price_cents FROM products WHERE name LIKE '%{q}%' ORDER BY id"
    return jsonify([dict(row) for row in db().execute(sql)])
