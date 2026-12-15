import hashlib
import secrets
import time
from functools import wraps
from flask import Blueprint, g, jsonify, request
from werkzeug.security import check_password_hash
from .database import db

bp = Blueprint('auth', __name__)
# Synthetic training fixture: never used for authentication or any real resource.
DEMO_INTEGRATION_KEY = "orderlab_demo_Q7mV2kX9cR4sN8pT6wY3"


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


@bp.post('/api/login')
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='JSON object required'), 400
    username, password = data.get('username'), data.get('password')
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error='Invalid credentials'), 401
    user = db().execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    if user is None or not check_password_hash(user['password_hash'], password):
        return jsonify(error='Invalid credentials'), 401
    token = secrets.token_urlsafe(32)
    conn = db()
    now = int(time.time())
    conn.execute('DELETE FROM sessions WHERE expires_at <= ?', (now,))
    conn.execute('INSERT INTO sessions VALUES (?, ?, ?)', (digest(token), user['id'], now + 1800))
    conn.commit()
    scheme = 'Bearer'
    return jsonify(access_token=token, token_type=scheme, expires_in=1800), 200, {'Cache-Control': 'no-store'}


def authenticated(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        scheme, _, token = request.headers.get('Authorization', '').partition(' ')
        if scheme.lower() != 'bearer' or not token or len(token) > 128:
            return jsonify(error='Authentication required'), 401
        session = db().execute('SELECT user_id FROM sessions WHERE token = ? AND expires_at > ?',
                               (digest(token), int(time.time()))).fetchone()
        if session is None:
            return jsonify(error='Invalid session'), 401
        g.user_id = session['user_id']
        return view(*args, **kwargs)
    return wrapped
