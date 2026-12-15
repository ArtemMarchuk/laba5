import sqlite3
from pathlib import Path
from flask import current_app, g
from werkzeug.security import generate_password_hash


def db():
    if 'db' not in g:
        g.db = sqlite3.connect(current_app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db


def close_db(_error=None):
    connection = g.pop('db', None)
    if connection is not None:
        connection.close()


def init_db():
    Path(current_app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    conn = db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, price_cents INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
            product_id INTEGER NOT NULL REFERENCES products(id),
            quantity INTEGER NOT NULL CHECK(quantity BETWEEN 1 AND 100));
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
            expires_at INTEGER NOT NULL);
    """)
    if not conn.execute('SELECT 1 FROM users LIMIT 1').fetchone():
        conn.executemany('INSERT INTO users VALUES (?, ?, ?)', [
            (1, 'alice', generate_password_hash('alice-demo-password')),
            (2, 'bob', generate_password_hash('bob-demo-password')),
        ])
        conn.executemany('INSERT INTO products VALUES (?, ?, ?)', [
            (1, 'Keyboard', 4500), (2, 'Mouse', 2200), (3, 'Monitor', 19900),
        ])
        conn.executemany('INSERT INTO orders VALUES (?, ?, ?, ?)', [
            (1, 1, 1, 1), (2, 2, 2, 2),
        ])
        conn.commit()
