from flask import Flask, render_template, request, jsonify, session, redirect, url_for, g
from flask_socketio import SocketIO, emit, join_room, leave_room
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from functools import wraps
import argparse
import base64
import json
import logging
import re

from werkzeug.security import check_password_hash
from utils import setup_logging, load_or_create_secret_key, verify_ed25519
from db_management import ChatDatabase, db, MAX_MEMBERS


# ---------------------------------------------------------------- config
def parse_args():
    parser = argparse.ArgumentParser(description='Flask Chat Application')
    parser.add_argument('--test_db', action='store_true', help='Use instance/test_chat_database.db')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=9090)
    args, _ = parser.parse_known_args()
    return args


try:
    args = parse_args()
except SystemExit:
    args = argparse.Namespace(test_db=False, host='127.0.0.1', port=9090)

TEST_MODE = bool(args.test_db)

app = Flask(__name__)
app.config['SECRET_KEY'] = load_or_create_secret_key('secret.key')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
db_name = 'test_chat_database.db' if TEST_MODE else 'chat_database.db'
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{db_name}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
# The E2E suite registers and logs in dozens of users per minute against one (possibly reused) server.
app.config['RATELIMIT_ENABLED'] = not TEST_MODE
db.init_app(app)
socketio = SocketIO(app, async_mode='threading')
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")
login_manager = LoginManager(app)
setup_logging()
active_users = {}   # username -> socket sid (last connection wins)

USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{3,32}$')
HEX32_RE = re.compile(r'^[0-9a-f]{64}$')
HEX64_RE = re.compile(r'^[0-9a-f]{128}$')
MAX_ENVELOPE_BYTES = 16 * 1024
MAX_COMMIT_BYTES = 128 * 1024
MAX_PREKEY_UPLOAD = 200

with app.app_context():
    db.create_all()   # idempotent: creates missing tables, never drops data


def get_chatdb():
    if 'chat_db' not in g:
        g.chat_db = ChatDatabase(db_name)
    return g.chat_db


@app.teardown_appcontext
def close_chatdb(exception):
    g.pop('chat_db', None)
    db.session.remove()


@app.after_request
def security_headers(resp):
    """Defence in depth for a web-delivered E2E client (docs/CLIENT-DELIVERY-AND-SHARED-BROWSERS.md §1.4)."""
    host = request.host
    resp.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        f"connect-src 'self' ws://{host} wss://{host}; worker-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('Referrer-Policy', 'no-referrer')
    resp.headers.setdefault('X-Frame-Options', 'DENY')
    return resp


class User(UserMixin):
    def __init__(self, id):
        self.id = id


@login_manager.user_loader
def load_user(user_id):
    try:
        if get_chatdb().getUser(user_id):
            return User(user_id)
    except Exception as e:
        logging.error(f"load_user {user_id}: {e}")
    return None


def serve_spa():
    return render_template('index.html')


def bad(msg, code=400):
    return jsonify({'status': 'BAD', 'message': msg}), code


def forbidden(msg='Access denied'):
    return jsonify({'status': 'FORBIDDEN', 'message': msg}), 403


def require_participant(f):
    """Authorisation = membership. Every chat-scoped route goes through here."""
    @wraps(f)
    def wrapper(chat_id, *a, **kw):
        if not get_chatdb().isParticipant(chat_id, session['username']):
            return forbidden()
        return f(chat_id, *a, **kw)
    return wrapper


def _valid_prekey(rec) -> bool:
    return (isinstance(rec, dict) and isinstance(rec.get('key_id'), int) and rec['key_id'] >= 0
            and isinstance(rec.get('public_key'), str) and HEX32_RE.match(rec['public_key']) is not None
            and isinstance(rec.get('signature'), str) and HEX64_RE.match(rec['signature']) is not None)


# ============================================================================
# HEALTH / AUTHENTICATION
# ============================================================================
@app.route('/api/health', methods=['GET'])
def health():
    """Used by Playwright global setup to refuse running against a non-test server."""
    return jsonify({'status': 'OK', 'test_mode': TEST_MODE})


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("60 per minute")
def login():
    if request.method == 'GET':
        return serve_spa()
    data = request.get_json(silent=True) or {}
    username, password = data.get('username', ''), data.get('password', '')
    user_data = get_chatdb().getUser(username)
    if user_data and check_password_hash(user_data['password'], password):
        login_user(User(username))
        session['username'] = username
        session['user_id'] = user_data['id']
        logging.info(f"{username} logged in")
        return jsonify({'status': 'OK', 'username': username, 'user_id': user_data['id']})
    logging.warning(f"Failed login for {username}")
    return jsonify({'status': 'BAD', 'message': 'Invalid credentials'}), 401


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("60 per minute")
def register():
    """Registration uploads the complete public key material in one request (KEY-LIFECYCLE.md §1)."""
    if request.method == 'GET':
        return serve_spa()
    d = request.get_json(silent=True) or {}
    username, password = d.get('username', ''), d.get('password', '')
    if not USERNAME_RE.match(username):
        return bad('Username must be 3-32 characters: letters, digits, . _ -')
    if len(password) < 6:
        return bad('Password must be at least 6 characters long')
    try:
        salt = base64.b64decode(d.get('passphrase_salt', ''))
    except Exception:
        return bad('Invalid passphrase salt')
    if len(salt) != 32:
        return bad('Passphrase salt must be 32 bytes')
    for field in ('identity_key', 'signing_key'):
        if not isinstance(d.get(field), str) or not HEX32_RE.match(d[field]):
            return bad(f'Invalid {field}')
    spk, otpks = d.get('signed_pre_key'), d.get('one_time_pre_keys', [])
    if not _valid_prekey(spk):
        return bad('Invalid signed pre-key')
    if not isinstance(otpks, list) or len(otpks) > MAX_PREKEY_UPLOAD or not all(_valid_prekey(k) for k in otpks):
        return bad('Invalid one-time pre-keys')
    ok, reason = get_chatdb().addUser(username, password, salt, d['identity_key'], d['signing_key'], spk, otpks)
    if ok:
        logging.info(f"User {username} registered")
        return jsonify({'status': 'OK'})
    if reason == 'exists':
        return bad('Username already exists')
    return jsonify({'status': 'ERROR', 'message': 'Registration failed due to a server error'}), 500


@app.route('/logout', methods=['GET', 'POST'])
@login_required
def logout():
    logout_user()
    session.clear()
    if request.method == 'POST':
        return jsonify({'status': 'OK'})
    return redirect(url_for('login'))


@app.route('/api/session', methods=['GET'])
def api_session():
    if 'username' in session:
        return jsonify({'status': 'OK', 'username': session['username'], 'user_id': session.get('user_id')})
    return jsonify({'status': 'UNAUTHORIZED', 'message': 'Not logged in'}), 401


# ============================================================================
# E2E KEY DIRECTORY / PRE-KEYS
# ============================================================================
@app.route('/api/e2e/passphrase_salt/<username>', methods=['GET'])
@login_required
def get_passphrase_salt(username):
    if username != session['username']:
        return forbidden()
    salt = get_chatdb().getPassphraseSalt(username)
    if not salt:
        return jsonify({'status': 'ERROR', 'message': 'Not found'}), 404
    return jsonify({'status': 'OK', 'passphrase_salt': base64.b64encode(salt).decode()})


@app.route('/api/e2e/public_key/<username>', methods=['GET'])
@login_required
def get_public_keys(username):
    rec = get_chatdb().getPublicKeys(username)
    if not rec:
        return jsonify({'status': 'ERROR', 'message': 'User not found'}), 404
    return jsonify({'status': 'OK', **rec})


@app.route('/api/e2e/claim_prekey/<username>', methods=['POST'])
@login_required
@limiter.limit("60 per minute")
def claim_prekey(username):
    rec = get_chatdb().claimPreKeyBundle(username, session['username'])
    if not rec:
        return jsonify({'status': 'ERROR', 'message': 'User not found'}), 404
    return jsonify({'status': 'OK', **rec})


@app.route('/api/e2e/prekey_status/<username>', methods=['GET'])
@login_required
def prekey_status(username):
    if username != session['username']:
        return forbidden()
    status = get_chatdb().getPreKeyStatus(username)
    if status is None:
        return jsonify({'status': 'ERROR', 'message': 'User not found'}), 404
    return jsonify({'status': 'OK', **status})


@app.route('/api/e2e/prekeys', methods=['POST'])
@login_required
def upload_prekeys():
    d = request.get_json(silent=True) or {}
    username = session['username']
    spk, otpks = d.get('signed_pre_key'), d.get('one_time_pre_keys') or []
    if spk is not None and not _valid_prekey(spk):
        return bad('Invalid signed pre-key')
    if not isinstance(otpks, list) or len(otpks) > MAX_PREKEY_UPLOAD or not all(_valid_prekey(k) for k in otpks):
        return bad('Invalid one-time pre-keys')
    result = {'status': 'OK', 'signed_pre_key_added': False, 'one_time_added': 0}
    if spk is not None:
        result['signed_pre_key_added'] = get_chatdb().addSignedPreKey(username, spk)
        if not result['signed_pre_key_added']:
            return bad('Signed pre-key id must be greater than the current one')
    if otpks:
        result['one_time_added'] = get_chatdb().addOneTimePreKeys(username, otpks)
    return jsonify(result)


# ============================================================================
# CONVERSATIONS
# ============================================================================
@app.route('/api/chats', methods=['GET'])
@login_required
def get_user_chats():
    return jsonify({'status': 'OK', 'chats': get_chatdb().getChatSummaries(session['username'])})


@app.route('/api/chat/<int:chat_id>', methods=['GET'])
@login_required
@require_participant
def get_chat(chat_id):
    include = request.args.get('messages', '1') != '0'
    chat = get_chatdb().getChat(chat_id, include_messages=include)
    if not chat:
        return jsonify({'status': 'ERROR', 'message': 'Chat not found'}), 404
    return jsonify({'status': 'OK', 'chat': chat})


@app.route('/api/create_chat', methods=['POST'])
@login_required
def create_chat():
    """The caller becomes the conversation creator (the only member allowed to change membership)."""
    d = request.get_json(silent=True) or {}
    participants = d.get('participants', [])
    if not isinstance(participants, list) or not participants or not all(isinstance(p, str) for p in participants):
        return bad('No participants specified')
    me = session['username']
    if len(set(participants) | {me}) > MAX_MEMBERS:
        return bad(f'At most {MAX_MEMBERS} participants')
    chat_id, created = get_chatdb().createConversation(me, participants)
    if not chat_id:
        return jsonify({'status': 'ERROR', 'message': 'Failed to create chat (unknown user?)'}), 400
    if created:
        for u in set(participants) - {me}:
            sid = active_users.get(u)
            if sid:
                socketio.emit('added_to_chat', {'chat_id': chat_id}, to=sid)
    return jsonify({'status': 'OK', 'chat_id': chat_id, 'created': created})


@app.route('/api/update_chat_name', methods=['POST'])
@login_required
def update_chat_name():
    d = request.get_json(silent=True) or {}
    chat_id, name = d.get('chat_id'), (d.get('name') or '').strip()[:100]
    if not chat_id or not get_chatdb().isParticipant(chat_id, session['username']):
        return forbidden()
    if not get_chatdb().updateChatName(chat_id, name):
        return bad('Only group chats can be renamed')
    socketio.emit('chat_renamed', {'chat_id': chat_id, 'new_name': name, 'renamed_by': session['username']},
                  room=f'chat_{chat_id}')
    return jsonify({'status': 'OK'})


@app.route('/api/send_message', methods=['POST'])
@login_required
@limiter.limit("100 per minute")
def send_message():
    """Stores an opaque envelope; validates only the envelope *shape* and size."""
    d = request.get_json(silent=True) or {}
    chat_id, envelope = d.get('chat_id'), d.get('envelope')
    if not chat_id or not isinstance(envelope, dict):
        return bad('chat_id and envelope required')
    if not all(k in envelope for k in ('v', 'kind', 'sender', 'nonce', 'ciphertext')):
        return bad('Malformed envelope')
    if envelope.get('sender') != session['username'] or envelope.get('kind') != 'tbgdh':
        return bad('Envelope sender/kind mismatch')
    envelope_json = json.dumps(envelope, separators=(',', ':'))
    if len(envelope_json) > MAX_ENVELOPE_BYTES:
        return bad('Envelope too large')
    if not get_chatdb().isParticipant(chat_id, session['username']):
        return forbidden()
    stored = get_chatdb().appendMessage(chat_id, session['username'], envelope_json)
    if not stored:
        return jsonify({'status': 'ERROR', 'message': 'Failed to save message'}), 500
    payload = {'chat_id': chat_id, 'id': stored['id'], 'seq': stored['seq'], 'sender': session['username'],
               'envelope': envelope, 'timestamp': stored['timestamp']}
    socketio.emit('new_message', payload, room=f'chat_{chat_id}')
    return jsonify({'status': 'OK', 'message': payload})


# ============================================================================
# EPOCH LOG (TBGDH v2) — every conversation, direct or group
# ============================================================================
@app.route('/api/chat/<int:chat_id>/epochs', methods=['GET'])
@login_required
@require_participant
def get_epochs(chat_id):
    since = request.args.get('since', 0, type=int)
    return jsonify({'status': 'OK', 'epochs': get_chatdb().getEpochs(chat_id, since)})


@app.route('/api/chat/<int:chat_id>/commit', methods=['POST'])
@login_required
@require_participant
@limiter.limit("60 per minute")
def commit_epoch(chat_id):
    """
    Append a signed commit. The server checks structure, epoch ordering (CAS), the creator
    rule, membership limits and the committer's signature with its stored public signing key.
    It cannot and does not inspect encapsulated secrets (TBGDH-PROTOCOL.md §9).
    """
    d = request.get_json(silent=True) or {}
    body_str, signature = d.get('body'), d.get('signature')
    if not isinstance(body_str, str) or not isinstance(signature, str) or not HEX64_RE.match(signature):
        return bad('body (string) and signature (hex) required')
    if len(body_str) > MAX_COMMIT_BYTES:
        return bad('Commit too large')
    try:
        body = json.loads(body_str)
    except Exception:
        return bad('Commit body is not JSON')
    if not isinstance(body, dict):
        return bad('Commit body must be an object')
    committer = session['username']
    keys = get_chatdb().getPublicKeys(committer)
    if not keys or not verify_ed25519(keys['signing_key'], ('GroupCommit|' + body_str).encode('utf-8'), signature):
        return bad('Invalid commit signature')
    code, payload = get_chatdb().commitEpoch(chat_id, committer, body, body_str, signature)
    if code != 200:
        return jsonify(payload), code
    room = f'chat_{chat_id}'
    if payload['type'] == 'remove':
        sid = active_users.get(payload['target'])
        if sid:
            socketio.server.leave_room(sid, room, namespace='/')
            socketio.emit('removed_from_chat', {'chat_id': chat_id, 'removed_by': committer}, to=sid)
    socketio.emit('chat_epoch', {'chat_id': chat_id, 'epoch': payload['epoch'], 'committer': committer,
                                 'type': payload['type'], 'target': payload['target'], 'kind': payload['kind']},
                  room=room)
    if payload['type'] == 'add':
        sid = active_users.get(payload['target'])
        if sid:
            socketio.emit('added_to_chat', {'chat_id': chat_id}, to=sid)
    return jsonify(payload)


# ============================================================================
# USERS / MISC
# ============================================================================
@app.route('/api/users', methods=['GET'])
@login_required
def get_all_users():
    return jsonify({'status': 'OK', 'users': [u for u in get_chatdb().getAllUsernames() if u != session['username']]})


@app.route('/update_timezone', methods=['POST'])
@login_required
def update_timezone():
    d = request.get_json(silent=True) or {}
    get_chatdb().updateUserTimezone(session['username'], d.get('timezone', 'UTC'))
    return jsonify({'status': 'OK'})


# ============================================================================
# SPA
# ============================================================================
@app.route('/')
def index():
    return serve_spa()


@app.route('/chat')
@app.route('/chat/<int:chat_id>')
@app.route('/new_chat')
@login_required
def spa_pages(chat_id=None):
    return serve_spa()


# ============================================================================
# SOCKETS
# ============================================================================
@socketio.on('connect')
def on_connect():
    if 'username' in session:
        active_users[session['username']] = request.sid
        socketio.emit('user_status_change', {'username': session['username'], 'status': 'online'})


@socketio.on('disconnect')
def on_disconnect():
    u = session.get('username')
    if u and active_users.get(u) == request.sid:
        del active_users[u]
        socketio.emit('user_status_change', {'username': u, 'status': 'offline'})


@socketio.on('join_chat')
def on_join_chat(data):
    if 'username' not in session:
        return
    chat_id = (data or {}).get('chat_id')
    if not chat_id or not get_chatdb().isParticipant(chat_id, session['username']):
        emit('error', {'message': 'Access denied'})
        return
    join_room(f'chat_{chat_id}')


@socketio.on('leave_chat')
def on_leave_chat(data):
    chat_id = (data or {}).get('chat_id')
    if chat_id:
        leave_room(f'chat_{chat_id}')


# ============================================================================
# ERRORS
# ============================================================================
@login_manager.unauthorized_handler
def unauthorized():
    if request.path.startswith('/api/'):
        return jsonify({'status': 'UNAUTHORIZED', 'message': 'Authentication required'}), 401
    return redirect(url_for('login'))


@app.errorhandler(404)
def not_found(error):
    if request.path.startswith('/api/'):
        return jsonify({'status': 'ERROR', 'message': 'Not found'}), 404
    return serve_spa()


if __name__ == '__main__':
    if TEST_MODE:
        print(f"Running with test database: {db_name}")
    socketio.run(app, debug=True, host=args.host, port=args.port, allow_unsafe_werkzeug=True)