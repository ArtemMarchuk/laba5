import os
import sqlite3
from flask import Flask, jsonify
from . import auth, products, orders
from .database import db, close_db, init_db


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(DATABASE=os.environ.get('ORDER_DB', 'data/orders.sqlite3'), MAX_CONTENT_LENGTH=16384)
    if config:
        app.config.update(config)
    app.teardown_appcontext(close_db)
    for blueprint in (auth.bp, products.bp, orders.bp):
        app.register_blueprint(blueprint)

    @app.get('/health')
    def health():
        db().execute('SELECT 1')
        return jsonify(status='ok')

    @app.errorhandler(sqlite3.Error)
    def database_error(_error):
        return jsonify(error='Database error'), 500

    with app.app_context():
        init_db()
    return app
