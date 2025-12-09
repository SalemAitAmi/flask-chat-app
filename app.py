from flask import Flask, render_template, request, jsonify, session, redirect, url_for, g
from flask_socketio import SocketIO, emit, join_room
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import logging
import base64
import json
from utils import setup_logging, get_key, get_utc_timestamp
from db_management import ChatDatabase, db
from werkzeug.security import check_password_hash
from pathlib import Path


# Parse command line arguments
parser = argparse.ArgumentParser(
    description='Secure Chat Application',
    epilog='''
Examples:
  python app.py                    # Start the application normally
  python app.py --test             # Run correctness tests with Playwright
  python app.py --perf-test        # Run performance tests with Playwright
  python app.py --hard --test      # Hard reset database and run tests
  
Playwright Testing:
  npm run test                     # Run correctness tests
  npm run test-perf                # Run performance tests
  npm run test-hard                # Run with database reset
  npm run test-all                 # Run all test types
  
Setup:
  ./setup-playwright.sh            # Install Playwright and dependencies
  npx playwright install chromium  # Install browser manually
    ''',
    formatter_class=argparse.RawDescriptionHelpFormatter
)
parser.add_argument('--test', action='store_true', 
                   help='Run all correctness tests using Playwright')
parser.add_argument('--perf-test', action='store_true', 
                   help='Run performance tests using Playwright')
parser.add_argument('--hard', action='store_true', 
                   help='Hard reset - use fresh database before testing')
args = parser.parse_args()

app = Flask(__name__)
app.config['SECRET_KEY'] = get_key('secret.key')

# Configure SQLAlchemy
db_name = 'chat_database.db'
db_path = Path(app.instance_path) / db_name
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{db_name}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize extensions
db.init_app(app)
socketio = SocketIO(app)
limiter = Limiter(get_remote_address, app=app)
login_manager = LoginManager(app)
setup_logging()
active_users = {}


# Database initialization
with app.app_context():
    if args.hard and db_path.exists():
        logging.info("Hard reset requested. Removing existing database...")
        db_path.unlink()
    
    if not db_path.exists():
        logging.info(f"Database '{db_name}' not found. Creating and initializing database...")
        chat_db = ChatDatabase(db_name)
        chat_db.createTables()
        chat_db.createIndexes()
        logging.info("Database initialized successfully.")


def get_chatdb():
    """Get or create per-request ChatDatabase instance."""
    if 'chat_db' not in g:
        g.chat_db = ChatDatabase(db_name)
    return g.chat_db


@app.teardown_appcontext
def close_chatdb(exception):
    """Clean up database connection on request teardown."""
    chat_db = g.pop('chat_db', None)
    if chat_db is not None:
        try:
            if hasattr(chat_db, 'connection') and chat_db.connection:
                chat_db.connection.close()
            db.session.remove()
        except Exception as e:
            logging.error("Error closing database connection: " + str(e))


class User(UserMixin):
    def __init__(self, id):
        self.id = id


@login_manager.user_loader
def load_user(user_id):
    return User(user_id)


# ============================================================================
# TEST RESULTS API (kept for frontend tests to submit results)
# ============================================================================

@app.route('/api/test/results', methods=['POST'])
def submit_test_results():
    """
    Submit test results from frontend to be saved as markdown files.
    
    Request JSON:
        - test_type: 'correctness' or 'performance'
        - results: Array of test result objects
        - markdown: Pre-formatted markdown string
    
    Returns JSON:
        - status: 'OK' on success, 'ERROR' on failure
        - file_path: Path where results were saved
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'status': 'ERROR', 'message': 'No data provided'}), 400
        
        test_type = data.get('test_type', 'unknown')
        results = data.get('results', [])
        markdown = data.get('markdown', '')
        
        if not results:
            return jsonify({'status': 'ERROR', 'message': 'No test results provided'}), 400
        
        # Create test_results directory if it doesn't exist
        output_dir = Path("test_results")
        output_dir.mkdir(exist_ok=True)
        
        # Generate filename
        import time
        timestamp = int(time.time())
        if test_type == 'performance':
            filename = f"performance_test_results_{timestamp}.md"
        else:
            filename = f"correctness_test_results_{timestamp}.md"
        
        output_file = output_dir / filename
        
        # Write markdown to file
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(markdown)
        
        logging.info(f"Test results saved to {output_file}")
        
        return jsonify({
            'status': 'OK', 
            'file_path': str(output_file),
            'test_count': len(results)
        })
        
    except Exception as e:
        logging.error(f"Error saving test results: {e}")
        return jsonify({'status': 'ERROR', 'message': f'Failed to save results: {str(e)}'}), 500


# ============================================================================
# AUTHENTICATION ROUTES
# ============================================================================

@app.route('/')
def index():
    """Root route - redirects to login page."""
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("60 per minute")
def login():
    """User login route."""
    if request.method == 'POST':
        data = request.json
        username = data.get('username')
        password = data.get('password')
        try:
            user_data = get_chatdb().getUser(username)
            if user_data and check_password_hash(user_data['password'], password):
                user = User(username)
                login_user(user)
                session['username'] = username
                session['user_id'] = user_data['id']
                logging.info(f"User {username} logged in successfully.")
                return jsonify({'status': 'OK', 'message': 'Login successful'})
            else:
                logging.warning(f"Failed login attempt for {username}.")
                return jsonify({'status': 'BAD', 'message': 'Invalid credentials'}), 401
        except Exception as e:
            logging.error(f"Error during login: {e}")
            return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500
    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("60 per minute")
def register():
    """User registration route."""
    if request.method == 'POST':
        data = request.json
        username = data.get('username')
        password = data.get('password')
        public_key_bundle = data.get('public_key_bundle')
        passphrase_salt = data.get('passphrase_salt')
        
        if not username or not password:
            return jsonify({'status': 'BAD', 'message': 'Username and password are required'}), 400
        
        if not public_key_bundle or not passphrase_salt:
            return jsonify({'status': 'BAD', 'message': 'E2E encryption data is required'}), 400
        
        if not public_key_bundle.get('identity_key'):
            return jsonify({'status': 'BAD', 'message': 'Identity key is required'}), 400
        
        if len(username) < 3:
            return jsonify({'status': 'BAD', 'message': 'Username must be at least 3 characters long'}), 400
            
        if len(password) < 6:
            return jsonify({'status': 'BAD', 'message': 'Password must be at least 6 characters long'}), 400
        
        try:
            import base64
            import json
            passphrase_salt_bytes = base64.b64decode(passphrase_salt)
            public_key_bundle_json = json.dumps(public_key_bundle)
            
            if get_chatdb().addUser(username, password):
                if get_chatdb().setUserPublicKeyBundle(username, public_key_bundle_json, passphrase_salt_bytes):
                    logging.info(f"User {username} registered successfully with E2E encryption.")
                    return jsonify({'status': 'OK', 'message': 'Registration successful'})
                else:
                    logging.error(f"Failed to set E2E data for {username}")
                    return jsonify({'status': 'ERROR', 'message': 'Failed to set up encryption'}), 500
            else:
                return jsonify({'status': 'BAD', 'message': 'Username already exists'}), 400
        except Exception as e:
            logging.error(f"Error during registration: {e}")
            return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500
    return render_template('register.html')


@app.route('/logout')
@login_required
def logout():
    """User logout route."""
    logout_user()
    session.clear()
    return redirect(url_for('login'))


@app.route('/test')
@login_required 
def test_page():
    """Test suite runner page."""
    return render_template('test.html')


# ============================================================================
# E2E ENCRYPTION API ROUTES
# ============================================================================

@app.route('/api/e2e/public_key/<username>', methods=['GET'])
@login_required
def get_user_public_key(username):
    """Get user's public key bundle for E2E encryption."""
    try:
        public_key_bundle_json = get_chatdb().getUserPublicKeyBundle(username)
        if public_key_bundle_json:
            import json
            public_key_bundle = json.loads(public_key_bundle_json)
            has_signed_prekey = public_key_bundle.get('signed_pre_key') is not None
            has_onetime_prekeys = bool(public_key_bundle.get('one_time_pre_keys'))
            
            return jsonify({
                'status': 'OK', 
                'public_key_bundle': public_key_bundle,
                'prekeys_available': has_signed_prekey and has_onetime_prekeys
            })
        else:
            return jsonify({'status': 'ERROR', 'message': 'User public key not found'}), 404
    except Exception as e:
        logging.error(f"Error getting public key for {username}: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/e2e/chat_nonce/<int:chat_id>', methods=['GET'])
@login_required
def get_chat_nonce(chat_id):
    """Get salt nonce for chat encryption key derivation."""
    try:
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        salt_nonce = get_chatdb().getChatSaltNonce(chat_id)
        if salt_nonce:
            import base64
            return jsonify({'status': 'OK', 'salt_nonce': base64.b64encode(salt_nonce).decode('utf-8')})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Chat nonce not found'}), 404
    except Exception as e:
        logging.error(f"Error getting chat nonce for {chat_id}: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/e2e/passphrase_salt/<username>', methods=['GET'])
@login_required
def get_user_passphrase_salt(username):
    """Get user's passphrase salt for key derivation."""
    try:
        if username != session['username']:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        salt = get_chatdb().getUserPassphraseSalt(username)
        if salt:
            import base64
            return jsonify({'status': 'OK', 'passphrase_salt': base64.b64encode(salt).decode('utf-8')})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Passphrase salt not found'}), 404
    except Exception as e:
        logging.error(f"Error getting passphrase salt for {username}: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500
    

@app.route('/api/e2e/prekey_status/<username>', methods=['GET'])
@login_required
def get_prekey_status(username):
    """Get pre-key status for a user."""
    try:
        if username != session['username']:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        status = get_chatdb().getPreKeyStatus(username)
        if status:
            needs_signed = status['signed_prekey_id'] is None
            needs_onetime = status['onetime_prekeys_count'] <= 5
            
            return jsonify({
                'status': 'OK',
                'signed_prekey_id': status['signed_prekey_id'],
                'signed_prekey_timestamp': status['signed_prekey_timestamp'] or 0,
                'onetime_prekeys_count': status['onetime_prekeys_count'],
                'next_onetime_key_id': status['next_onetime_key_id'],
                'needs_prekeys': needs_signed or needs_onetime
            })
        else:
            return jsonify({
                'status': 'OK',
                'signed_prekey_id': None,
                'signed_prekey_timestamp': 0,
                'onetime_prekeys_count': 0,
                'next_onetime_key_id': 1,
                'needs_prekeys': True
            })
    except Exception as e:
        logging.error(f"Error getting pre-key status for {username}: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/e2e/update_signed_prekey', methods=['POST'])
@login_required
def update_signed_prekey():
    """Update user's signed pre-key."""
    try:
        data = request.json
        username = data.get('username')
        signed_pre_key = data.get('signed_pre_key')
        
        if username != session['username']:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        if not signed_pre_key:
            return jsonify({'status': 'BAD', 'message': 'Signed pre-key required'}), 400
        
        required_fields = ['key_id', 'public_key', 'signature', 'timestamp']
        for field in required_fields:
            if field not in signed_pre_key:
                return jsonify({'status': 'BAD', 'message': f'Missing field: {field}'}), 400
        
        success = get_chatdb().updateSignedPreKey(username, signed_pre_key)
        if success:
            logging.info(f"Updated signed pre-key for {username}")
            return jsonify({'status': 'OK'})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Failed to update signed pre-key'}), 500
    except Exception as e:
        logging.error(f"Error updating signed pre-key: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/e2e/add_onetime_prekeys', methods=['POST'])
@login_required
def add_onetime_prekeys():
    """Add one-time pre-keys for a user."""
    try:
        data = request.json
        username = data.get('username')
        one_time_pre_keys = data.get('one_time_pre_keys', [])
        
        if username != session['username']:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        if not one_time_pre_keys:
            return jsonify({'status': 'BAD', 'message': 'No pre-keys provided'}), 400
        
        for i, key in enumerate(one_time_pre_keys):
            if 'key_id' not in key or 'public_key' not in key:
                return jsonify({'status': 'BAD', 'message': f'Invalid pre-key at index {i}'}), 400
        
        added_count = get_chatdb().addOneTimePreKeys(username, one_time_pre_keys)
        if added_count > 0:
            logging.info(f"Added {added_count} one-time pre-keys for {username}")
            return jsonify({'status': 'OK', 'added_count': added_count})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Failed to add pre-keys'}), 500
    except Exception as e:
        logging.error(f"Error adding one-time pre-keys: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/e2e/consume_onetime_prekey/<username>', methods=['POST'])
@login_required
def consume_onetime_prekey(username):
    """Consume (mark as used) a one-time pre-key."""
    try:
        data = request.json
        key_id = data.get('key_id')
        
        if not key_id:
            return jsonify({'status': 'BAD', 'message': 'Key ID required'}), 400
        
        success = get_chatdb().consumeOneTimePreKey(username, key_id)
        if success:
            return jsonify({'status': 'OK'})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Failed to consume pre-key'}), 404
    except Exception as e:
        logging.error(f"Error consuming one-time pre-key: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


# ============================================================================
# GROUP ENCRYPTION API ROUTES
# ============================================================================

@app.route('/api/group/tree_state', methods=['POST'])
@login_required
def save_group_tree_state():
    """Save group tree state for TBGDH encryption."""
    try:
        data = request.json
        chat_id = data.get('chat_id')
        tree_state = data.get('tree_state')
        
        if not chat_id or not tree_state:
            return jsonify({'status': 'BAD', 'message': 'Missing required fields'}), 400
        
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        import json
        tree_state_json = json.dumps(tree_state)
        
        success = get_chatdb().saveGroupTreeState(chat_id, tree_state_json, session['username'])
        
        if success:
            socketio.emit(
                'group_tree_update',
                {
                    'chat_id': chat_id,
                    'tree_state': tree_state,
                    'updated_by': session['username']
                },
                room=f'chat_{chat_id}',
                include_self=False
            )
            return jsonify({'status': 'OK'})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Failed to save tree state'}), 500
            
    except Exception as e:
        logging.error(f"Error saving group tree state: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/group/tree_state/<int:chat_id>', methods=['GET'])
@login_required
def get_group_tree_state(chat_id):
    """Get group tree state for TBGDH encryption."""
    try:
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        tree_state_json = get_chatdb().getGroupTreeState(chat_id)
        
        if tree_state_json:
            import json
            tree_state = json.loads(tree_state_json)
            return jsonify({'status': 'OK', 'tree_state': tree_state})
        else:
            return jsonify({'status': 'OK', 'tree_state': None})
            
    except Exception as e:
        logging.error(f"Error getting group tree state: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


# ============================================================================
# CHAT MANAGEMENT API ROUTES
# ============================================================================

@app.route('/api/chats', methods=['GET'])
@login_required
def get_user_chats():
    """Get all chats for the current user."""
    try:
        chat_ids = get_chatdb().getUserChats(session['username'])
        if chat_ids is None:
            return jsonify({'status': 'ERROR', 'message': 'Error fetching chats'}), 500
        
        chats = []
        for chat_id in chat_ids:
            chat_data = get_chatdb().getChat(chat_id)
            if chat_data:
                if chat_data['messages']:
                    last_msg = chat_data['messages'][-1].copy()
                    import json
                    try:
                        last_msg['encrypted_message'] = json.loads(last_msg['message'])
                    except json.JSONDecodeError:
                        last_msg['encrypted_message'] = None
                        last_msg['legacy_message'] = last_msg['message']
                    chat_data['last_message'] = last_msg
                else:
                    chat_data['last_message'] = None
                
                del chat_data['messages']
                chats.append(chat_data)
        
        return jsonify({'status': 'OK', 'chats': chats})
    except Exception as e:
        logging.error(f"Error getting user chats: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/chat/<int:chat_id>', methods=['GET'])
@login_required
def get_chat(chat_id):
    """Get complete chat data by ID including all messages."""
    try:
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        chat_data = get_chatdb().getChat(chat_id)
        if not chat_data:
            return jsonify({'status': 'ERROR', 'message': 'Chat not found'}), 404
        
        return jsonify({'status': 'OK', 'chat': chat_data})
    except Exception as e:
        logging.error(f"Error getting chat {chat_id}: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/create_chat', methods=['POST'])
@login_required
def create_chat():
    """Create a new chat conversation."""
    try:
        data = request.json
        participants = data.get('participants', [])
        
        if not participants:
            return jsonify({'status': 'BAD', 'message': 'No participants specified'}), 400
        
        if session['username'] not in participants:
            participants.append(session['username'])
        
        chat_id = get_chatdb().createConversation(*participants)
        if chat_id:
            return jsonify({'status': 'OK', 'chat_id': chat_id})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Failed to create chat'}), 500
    except Exception as e:
        logging.error(f"Error creating chat: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/add_user_to_chat', methods=['POST'])
@login_required
def add_user_to_chat():
    """Add a user to an existing chat."""
    try:
        data = request.json
        chat_id = data.get('chat_id')
        username = data.get('username')
        
        if not chat_id or not username:
            return jsonify({'status': 'BAD', 'message': 'Chat ID and username required'}), 400
        
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        if get_chatdb().addUserToConversation(chat_id, username):
            socketio.emit(
                'user_added',
                {
                    'chat_id': chat_id,
                    'username': username,
                    'added_by': session['username']
                },
                room=f'chat_{chat_id}'
            )
            return jsonify({'status': 'OK', 'message': 'User added successfully'})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Failed to add user'}), 500
    except Exception as e:
        logging.error(f"Error adding user to chat: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/remove_user_from_chat', methods=['POST'])
@login_required
def remove_user_from_chat():
    """Remove a user from a group chat."""
    try:
        data = request.json
        chat_id = data.get('chat_id')
        username = data.get('username')
        
        if not chat_id or not username:
            return jsonify({'status': 'BAD', 'message': 'Chat ID and username required'}), 400
        
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        if username == session['username']:
            return jsonify({'status': 'ERROR', 'message': 'Cannot remove yourself'}), 400
        
        if get_chatdb().removeUserFromConversation(chat_id, username):
            socketio.emit(
                'user_removed',
                {
                    'chat_id': chat_id,
                    'username': username,
                    'removed_by': session['username']
                },
                room=f'chat_{chat_id}'
            )
            return jsonify({'status': 'OK', 'message': 'User removed successfully'})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Failed to remove user'}), 500
    except Exception as e:
        logging.error(f"Error removing user from chat: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/api/update_chat_name', methods=['POST'])
@login_required
def update_chat_name():
    """Update the display name of a group chat."""
    try:
        data = request.json
        chat_id = data.get('chat_id')
        name = data.get('name', '').strip()
        
        if not chat_id:
            return jsonify({'status': 'BAD', 'message': 'Chat ID required'}), 400
        
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        if get_chatdb().updateChatName(chat_id, name):
            socketio.emit(
                'chat_renamed',
                {
                    'chat_id': chat_id,
                    'new_name': name,
                    'renamed_by': session['username']
                },
                room=f'chat_{chat_id}'
            )
            return jsonify({'status': 'OK', 'message': 'Chat renamed successfully'})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Failed to rename chat'}), 500
    except Exception as e:
        logging.error(f"Error renaming chat: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


# ============================================================================
# MESSAGE API ROUTES
# ============================================================================

@app.route('/api/send_message', methods=['POST'])
@login_required
@limiter.limit("100 per minute")
def send_message():
    """Send an encrypted message to a chat."""
    try:
        data = request.json
        chat_id = data.get('chat_id')
        encrypted_message = data.get('encrypted_message')
        message_counter = data.get('message_counter')
        
        if not encrypted_message:
            return jsonify({'status': 'BAD', 'message': 'Encrypted message required'}), 400
        
        if not chat_id:
            return jsonify({'status': 'BAD', 'message': 'Chat ID required'}), 400
        
        if message_counter is None:
            return jsonify({'status': 'BAD', 'message': 'Message counter required'}), 400
        
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return jsonify({'status': 'ERROR', 'message': 'Access denied'}), 403
        
        import json
        encrypted_msg_json = json.dumps(encrypted_message)
        if not get_chatdb().appendMessage(chat_id, session['username'], encrypted_msg_json, message_counter):
            return jsonify({'status': 'ERROR', 'message': 'Failed to save message'}), 500
        
        current_timestamp = get_utc_timestamp()
        
        socketio.emit(
            'new_message',
            {
                'chat_id': chat_id,
                'sender': session['username'],
                'sender_id': session['user_id'],
                'encrypted_message': encrypted_message,
                'counter': message_counter,
                'timestamp': current_timestamp
            },
            room=f'chat_{chat_id}'
        )
        
        logging.info(f"Message sent by {session['username']} to chat {chat_id}")
        return jsonify({'status': 'OK', 'message': 'Message sent', 'timestamp': current_timestamp})
    except Exception as e:
        logging.error(f"Error sending message: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


# ============================================================================
# USER API ROUTES
# ============================================================================

@app.route('/api/users', methods=['GET'])
@login_required
def get_all_users():
    """Get list of all usernames for autocomplete."""
    try:
        users = get_chatdb().getAllUsers()
        if users:
            usernames = [u['username'] for u in users if u['username'] != session['username']]
            return jsonify({'status': 'OK', 'users': usernames})
        else:
            return jsonify({'status': 'ERROR', 'message': 'Error fetching users'}), 500
    except Exception as e:
        logging.error(f"Error getting users: {e}")
        return jsonify({'status': 'ERROR', 'message': 'Server error'}), 500


@app.route('/update_timezone', methods=['POST'])
@login_required
def update_timezone():
    """Update user's timezone preference."""
    data = request.json
    timezone = data.get('timezone', 'UTC')
    try:
        get_chatdb().updateUserTimezone(session['username'], timezone)
        return jsonify({'status': 'OK'})
    except Exception as e:
        logging.error(f"Error updating timezone: {e}")
        return jsonify({'status': 'ERROR'}), 500


# ============================================================================
# PAGE ROUTES
# ============================================================================

@app.route('/chat')
@login_required
def chat_select():
    """Chat selection/list page."""
    return render_template('chat_select.html', username=session['username'])


@app.route('/chat/<int:chat_id>')
@login_required
def chat_view(chat_id):
    """Individual chat conversation page."""
    try:
        user_chats = get_chatdb().getUserChats(session['username'])
        if chat_id not in user_chats:
            return render_template('error.html', 
                                   message="You don't have access to this chat",
                                   return_url=url_for('chat_select'))

        chat_data = get_chatdb().getChat(chat_id)
        if not chat_data:
            return render_template('error.html', 
                                   message="Chat not found",
                                   return_url=url_for('chat_select'))

        return render_template('chat.html', 
                               chat_data=chat_data,
                               username=session['username'],
                               user_id=session['user_id'])
    except Exception as e:
        logging.error(f"Error loading chat {chat_id}: {e}")
        return render_template('error.html', message="Error loading chat"), 500


@app.route('/new_chat')
@login_required
def new_chat():
    """New chat creation page."""
    return render_template('new_chat.html', username=session['username'])


# ============================================================================
# WEBSOCKET HANDLERS
# ============================================================================

@socketio.on('join_chat')
def on_join_chat(data):
    """WebSocket handler for joining a chat room."""
    if 'username' not in session:
        return
    
    chat_id = data.get('chat_id')
    if not chat_id:
        return
    
    user_chats = get_chatdb().getUserChats(session['username'])
    if chat_id not in user_chats:
        emit('error', {'message': 'Access denied'})
        return
    
    room = f'chat_{chat_id}'
    join_room(room)
    logging.info(f"{session['username']} joined chat room {chat_id}")


@socketio.on('connect')
def on_connect():
    """WebSocket handler for client connection."""
    if 'username' in session:
        username = session['username']
        active_users[username] = request.sid
        socketio.emit('user_status_change', {'username': username, 'status': 'online'})
        logging.info(f"{username} connected")


@socketio.on('disconnect')
def on_disconnect():
    """WebSocket handler for client disconnection."""
    if 'username' in session:
        username = session['username']
        if username in active_users:
            del active_users[username]
            socketio.emit('user_status_change', {'username': username, 'status': 'offline'})
            logging.info(f"{username} disconnected")


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(404)
def not_found(error):
    """Handle 404 Not Found errors."""
    logging.error(f"404 error: {error}")
    return render_template('error.html', message="Page not found"), 404


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

if __name__ == '__main__':
    # Check if we need to run tests
    if args.test or args.perf_test:
        import asyncio
        from playwright_integration import PlaywrightPythonIntegration
        
        async def run_playwright_tests():
            print("🎭 Starting Playwright-based test execution...")
            print()
            
            integration = PlaywrightPythonIntegration()
            
            # Determine test type
            test_type = 'performance' if args.perf_test else 'all'
            
            # Run tests
            success = await integration.run_tests(test_type, args.hard)
            
            if success:
                print()
                print("✅ Test execution completed successfully!")
                print("📁 Results saved to test_results/ directory")
            else:
                print()
                print("❌ Test execution failed!")
                print("💡 Troubleshooting steps:")
                print("1. Ensure Node.js is installed")
                print("2. Run: npm install")
                print("3. Run: npx playwright install chromium")
                print("4. Check that Flask dependencies are installed")
                
                return False
            
            return True
        
        # Run Playwright tests
        try:
            success = asyncio.run(run_playwright_tests())
            sys.exit(0 if success else 1)
        except KeyboardInterrupt:
            print("\n🛑 Test execution interrupted by user")
            sys.exit(1)
        except Exception as e:
            print(f"\n💥 Unexpected error: {e}")
            sys.exit(1)
    else:
        # Normal app execution
        socketio.run(app, debug=True, host='127.0.0.1', port=9090)