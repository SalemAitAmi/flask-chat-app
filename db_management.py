#!/usr/bin/python3
import logging
from werkzeug.security import generate_password_hash
from datetime import datetime
from typing import List, Dict, Optional
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func, desc


# Initialize SQLAlchemy
db = SQLAlchemy()

# Define Models
class User(db.Model):
    __tablename__ = 'user_table'
    
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(256), unique=True, nullable=False, index=True)
    password = db.Column(db.String(256), nullable=False)
    timezone = db.Column(db.String(64), nullable=False, default='UTC')
    created_at = db.Column(db.Integer, default=lambda: int(datetime.now().timestamp()))
    
    # E2E Encryption fields
    public_key_bundle = db.Column(db.Text)  # JSON serialized PublicKeyBundle
    passphrase_salt = db.Column(db.LargeBinary)  # Salt for passphrase-based key derivation
    
    # Relationships
    sent_messages = db.relationship('Message', backref='sender', lazy='dynamic', foreign_keys='Message.sender_id')
    conversations = db.relationship('ConversationParticipant', backref='user', lazy='dynamic')

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'password': self.password,
            'timezone': self.timezone,
            'created_at': self.created_at
        }


class Conversation(db.Model):
    __tablename__ = 'conversations'
    
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.Text)
    is_group_chat = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.Integer, nullable=False)
    last_message_at = db.Column(db.Integer, index=True)
    
    # E2E Encryption fields
    salt_nonce = db.Column(db.LargeBinary)  # Random nonce for master seed derivation
    
    # Relationships
    messages = db.relationship('Message', backref='conversation', lazy='dynamic', cascade='all, delete-orphan')
    participants = db.relationship('ConversationParticipant', backref='conversation', lazy='dynamic', cascade='all, delete-orphan')

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'is_group_chat': self.is_group_chat,
            'created_at': self.created_at,
            'last_message_at': self.last_message_at
        }


class ConversationParticipant(db.Model):
    __tablename__ = 'conversation_participants'
    
    conversation_id = db.Column(db.Integer, db.ForeignKey('conversations.id'), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user_table.id'), primary_key=True)
    joined_at = db.Column(db.Integer, default=lambda: int(datetime.now().timestamp()))
    
    # E2E Encryption field for group chats
    # Each participant gets the group secret encrypted with their public key
    encrypted_group_secret = db.Column(db.Text)  # JSON serialized encrypted secret
    
    # Add indexes
    __table_args__ = (
        db.Index('idx_participant_userid', 'user_id'),
        db.Index('idx_participant_convid', 'conversation_id'),
    )


class Message(db.Model):
    __tablename__ = 'messages'
    
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    conversation_id = db.Column(db.Integer, db.ForeignKey('conversations.id'), nullable=False, index=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('user_table.id'), nullable=False)
    message = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.Integer, default=lambda: int(datetime.now().timestamp()), index=True)
    
    # E2E Encryption fields
    message_counter = db.Column(db.Integer, nullable=False, default=0)  # For HKDF chain
    
    # Add composite index for performance
    __table_args__ = (
        db.Index('idx_msg_convid_time', 'conversation_id', 'timestamp'),
    )

    def to_dict(self):
        return {
            'id': self.id,
            'conversation_id': self.conversation_id,
            'sender_id': self.sender_id,
            'sender': self.sender.username,
            'message': self.message,
            'timestamp': self.timestamp,
            'counter': self.message_counter
        }


class ChatDatabase:
    """Database class for managing chat operations using SQLAlchemy."""

    def __init__(self, database_name):
        """
        Initialize the database connection.
        This class now serves as a wrapper around SQLAlchemy models.
        
        :param database_name: Name of the SQLite database file (kept for compatibility).
        """
        self.database_name = database_name
        

    def createTables(self):
        """Create all necessary database tables."""
        try:
            db.create_all()
            logging.info("Database tables created successfully.")
        except Exception as e:
            logging.error(f"Error creating tables: {e}")
            
    def createIndexes(self):
        """Create database indexes for performance optimization."""
        # Indexes are now defined in the model classes
        # This method is kept for backward compatibility
        logging.info("Database indexes created successfully.")

    def generateSampleData(self):
        """Sample data generation is now handled client-side for E2E encryption."""
        logging.info("Sample data generation skipped - handled client-side for E2E encryption.")

    # Helper functions (unexposed)
    def _getUserIdFromUsername(self, username: str) -> Optional[int]:
        """Get user ID from username."""
        try:
            user = User.query.filter_by(username=username).first()
            return user.id if user else None
        except Exception as e:
            logging.error(f"Error getting user ID for {username}: {e}")
            return None

    def _getUsernameFromId(self, user_id: int) -> Optional[str]:
        """Get username from user ID."""
        try:
            user = User.query.get(user_id)
            return user.username if user else None
        except Exception as e:
            logging.error(f"Error getting username for ID {user_id}: {e}")
            return None

    def _getDirectChat(self, chat_id: int) -> Optional[Dict]:
        """Get direct chat data."""
        try:
            conv = Conversation.query.filter_by(id=chat_id, is_group_chat=False).first()
            
            if not conv:
                return None
            
            # Get participants
            participants = []
            for cp in conv.participants:
                participants.append({
                    'id': cp.user.id,
                    'username': cp.user.username
                })
            
            # Get messages
            messages = []
            for msg in conv.messages.order_by(Message.timestamp):
                messages.append({
                    'id': msg.id,
                    'sender_id': msg.sender_id,
                    'sender': msg.sender.username,
                    'message': msg.message,
                    'timestamp': msg.timestamp
                })
            
            return {
                'id': conv.id,
                'type': 'direct',
                'created_at': conv.created_at,
                'last_message_at': conv.last_message_at,
                'participants': participants,
                'messages': messages
            }
        except Exception as e:
            logging.error(f"Error getting direct chat {chat_id}: {e}")
            return None

    def _getGroupChat(self, chat_id: int) -> Optional[Dict]:
        """Get group chat data."""
        try:
            conv = Conversation.query.filter_by(id=chat_id, is_group_chat=True).first()
            
            if not conv:
                return None
            
            # Get participants
            participants = []
            for cp in conv.participants:
                participants.append({
                    'id': cp.user.id,
                    'username': cp.user.username,
                    'joined_at': cp.joined_at
                })
            
            # Get messages
            messages = []
            for msg in conv.messages.order_by(Message.timestamp):
                messages.append({
                    'id': msg.id,
                    'sender_id': msg.sender_id,
                    'sender': msg.sender.username,
                    'message': msg.message,
                    'timestamp': msg.timestamp
                })
            
            return {
                'id': conv.id,
                'type': 'group',
                'name': conv.name,
                'created_at': conv.created_at,
                'last_message_at': conv.last_message_at,
                'participants': participants,
                'messages': messages
            }
        except Exception as e:
            logging.error(f"Error getting group chat {chat_id}: {e}")
            return None

    # E2E Encryption API methods
    def setUserPublicKeyBundle(self, username: str, public_key_bundle_json: str, passphrase_salt: bytes) -> bool:
        """Store a user's public key bundle and passphrase salt."""
        try:
            user = User.query.filter_by(username=username).first()
            if not user:
                logging.error(f"User {username} not found when setting public key bundle")
                return False
            
            user.public_key_bundle = public_key_bundle_json
            user.passphrase_salt = passphrase_salt
            db.session.commit()
            logging.debug(f"Public key bundle set for user {username}")
            return True
        except Exception as e:
            logging.error(f"Error setting public key bundle for {username}: {e}")
            db.session.rollback()
            return False
    
    def getUserPublicKeyBundle(self, username: str) -> Optional[str]:
        """Get a user's public key bundle JSON."""
        try:
            user = User.query.filter_by(username=username).first()
            if user and user.public_key_bundle:
                return user.public_key_bundle
            return None
        except Exception as e:
            logging.error(f"Error getting public key bundle for {username}: {e}")
            return None
    
    def getUserPassphraseSalt(self, username: str) -> Optional[bytes]:
        """Get a user's passphrase salt."""
        try:
            user = User.query.filter_by(username=username).first()
            if user and user.passphrase_salt:
                return user.passphrase_salt
            return None
        except Exception as e:
            logging.error(f"Error getting passphrase salt for {username}: {e}")
            return None
    
    def setChatSaltNonce(self, conversation_id: int, salt_nonce: bytes) -> bool:
        """Set the salt nonce for a conversation."""
        try:
            conv = Conversation.query.get(conversation_id)
            if not conv:
                logging.error(f"Conversation {conversation_id} not found")
                return False
            
            conv.salt_nonce = salt_nonce
            db.session.commit()
            logging.debug(f"Salt nonce set for conversation {conversation_id}")
            return True
        except Exception as e:
            logging.error(f"Error setting salt nonce for conversation {conversation_id}: {e}")
            db.session.rollback()
            return False
    
    def getChatSaltNonce(self, conversation_id: int) -> Optional[bytes]:
        """Get the salt nonce for a conversation."""
        try:
            conv = Conversation.query.get(conversation_id)
            if conv and conv.salt_nonce:
                return conv.salt_nonce
            return None
        except Exception as e:
            logging.error(f"Error getting salt nonce for conversation {conversation_id}: {e}")
            return None
    
    def getNextMessageCounter(self, conversation_id: int) -> int:
        """Get the next message counter for a conversation."""
        try:
            last_message = Message.query.filter_by(conversation_id=conversation_id).order_by(Message.message_counter.desc()).first()
            if last_message:
                return last_message.message_counter + 1
            else:
                return 0
        except Exception as e:
            logging.error(f"Error getting next message counter for conversation {conversation_id}: {e}")
            return 0
    
    def setEncryptedGroupSecret(self, conversation_id: int, user_id: int, encrypted_secret_json: str) -> bool:
        """
        Set the encrypted group secret for a specific participant.
        
        This stores the group secret encrypted with the participant's public key,
        allowing them to decrypt it and derive the conversation's master seed.
        
        :param conversation_id: The conversation ID
        :param user_id: The user ID
        :param encrypted_secret_json: JSON-serialized encrypted group secret
        :return: True if successful, False otherwise
        """
        try:
            participant = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id,
                user_id=user_id
            ).first()
            
            if not participant:
                logging.error(f"Participant not found: user {user_id} in conversation {conversation_id}")
                return False
            
            participant.encrypted_group_secret = encrypted_secret_json
            db.session.commit()
            logging.debug(f"Encrypted group secret set for user {user_id} in conversation {conversation_id}")
            return True
        except Exception as e:
            logging.error(f"Error setting encrypted group secret: {e}")
            db.session.rollback()
            return False
    
    def getEncryptedGroupSecret(self, conversation_id: int, user_id: int) -> Optional[str]:
        """
        Get the encrypted group secret for a specific participant.
        
        :param conversation_id: The conversation ID
        :param user_id: The user ID
        :return: JSON-serialized encrypted group secret, or None if not found
        """
        try:
            participant = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id,
                user_id=user_id
            ).first()
            
            if participant and participant.encrypted_group_secret:
                return participant.encrypted_group_secret
            return None
        except Exception as e:
            logging.error(f"Error getting encrypted group secret: {e}")
            return None
    
    def getAllEncryptedGroupSecrets(self, conversation_id: int) -> Optional[Dict[int, str]]:
        """
        Get all encrypted group secrets for a conversation (for all participants).
        
        Useful for bulk operations or verification.
        
        :param conversation_id: The conversation ID
        :return: Dictionary mapping user_id to encrypted_secret_json, or None on error
        """
        try:
            participants = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id
            ).all()
            
            result = {}
            for participant in participants:
                if participant.encrypted_group_secret:
                    result[participant.user_id] = participant.encrypted_group_secret
            
            return result
        except Exception as e:
            logging.error(f"Error getting all encrypted group secrets for conversation {conversation_id}: {e}")
            return None

    # Public API methods
    def addUser(self, username: str, password: str) -> bool:
        """
        Add a new user to the user_table.

        :param username: The username to add.
        :param password: The plaintext password (will be hashed).
        :return: True if the user was added successfully, False if the user already exists or an error occurs.
        """
        try:
            existing_user = User.query.filter_by(username=username).first()
            if existing_user:
                logging.warning(f"Attempt to register existing user: {username}")
                return False
                
            hashed_pw = generate_password_hash(password)
            user = User(username=username, password=hashed_pw)
            db.session.add(user)
            db.session.commit()
            logging.debug(f"User {username} registered successfully.")
            return True
        except Exception as e:
            logging.error(f"Error adding user {username}: {e}")
            db.session.rollback()
            return False

    def getUser(self, username: str) -> Optional[Dict]:
        """
        Fetch a user record from the user_table.

        :param username: The username to fetch.
        :return: The user record as a dictionary if found, otherwise None.
        """
        try:
            user = User.query.filter_by(username=username).first()
            if user:
                return user.to_dict()
            return None
        except Exception as e:
            logging.error(f"Error fetching user {username}: {e}")
            return None

    def getAllUsers(self) -> Optional[List[Dict]]:
        """
        Retrieve all users from the user_table.

        :return: A list of user records as dictionaries, or None if an error occurs.
        """
        try:
            users = User.query.all()
            return [{'id': u.id, 'username': u.username, 'timezone': u.timezone, 'created_at': u.created_at} 
                   for u in users]
        except Exception as e:
            logging.error(f"Error fetching all users: {e}")
            return None

    def getChat(self, chat_id: int) -> Optional[Dict]:
        """
        Get a complete chat by its ID.
        
        :param chat_id: The ID of the chat to retrieve.
        :return: A dictionary containing the entire chat data or None if not found.
        """
        try:
            conv = Conversation.query.get(chat_id)
            
            if not conv:
                logging.error(f"Chat {chat_id} not found")
                return None
            
            if conv.is_group_chat:
                return self._getGroupChat(chat_id)
            else:
                return self._getDirectChat(chat_id)
        except Exception as e:
            logging.error(f"Error getting chat {chat_id}: {e}")
            return None

    def getUserChats(self, username: str) -> Optional[List[int]]:
        """
        Get all chat IDs for a user.
        
        :param username: The username to get chats for.
        :return: A list of chat IDs or None if error.
        """
        try:
            user = User.query.filter_by(username=username).first()
            if not user:
                return []
            
            # Get all conversations where user is a participant
            conversations = db.session.query(Conversation.id).join(
                ConversationParticipant, 
                Conversation.id == ConversationParticipant.conversation_id
            ).filter(
                ConversationParticipant.user_id == user.id
            ).order_by(
                desc(func.coalesce(Conversation.last_message_at, 0))
            ).all()
            
            return [conv[0] for conv in conversations]
        except Exception as e:
            logging.error(f"Error getting chats for {username}: {e}")
            return None

    def createConversation(self, *usernames: str) -> Optional[int]:
        """
        Create a new conversation between users.
        
        :param usernames: Variable number of usernames to include in the conversation.
        :return: The conversation ID if created successfully, None otherwise.
        """
        if len(usernames) < 2:
            logging.error("At least two users are required to create a conversation.")
            return None
        
        if len(usernames) > 16:  # Max group size
            logging.error("Cannot create conversation with more than 16 users.")
            return None
            
        try:
            # Get user IDs and check if all users exist
            users = []
            for username in usernames:
                user = User.query.filter_by(username=username).first()
                if not user:
                    logging.error(f"User {username} is not registered!")
                    return None
                users.append(user)
            
            # Remove duplicates
            users = list(set(users))
            user_ids = [u.id for u in users]
            
            # For two users, check if they already have a direct conversation
            if len(users) == 2:
                # Check for existing direct conversation
                existing_conv = db.session.query(Conversation).join(
                    ConversationParticipant,
                    Conversation.id == ConversationParticipant.conversation_id
                ).filter(
                    Conversation.is_group_chat == False,
                    ConversationParticipant.user_id.in_(user_ids)
                ).group_by(Conversation.id).having(
                    func.count(ConversationParticipant.user_id) == 2
                ).first()
                
                if existing_conv:
                    # Verify it only has these two users
                    participant_count = ConversationParticipant.query.filter_by(
                        conversation_id=existing_conv.id
                    ).count()
                    
                    if participant_count == 2:
                        logging.warning("Direct conversation already exists!")
                        return existing_conv.id
            
            # Create new conversation
            is_group = len(users) > 2
            from utils import get_utc_timestamp
            timestamp = get_utc_timestamp()
            
            # Generate salt nonce for E2E encryption (using secrets module)
            import secrets
            salt_nonce = secrets.token_bytes(32)
            
            conv = Conversation(
                is_group_chat=is_group,
                created_at=timestamp,
                salt_nonce=salt_nonce
            )
            db.session.add(conv)
            db.session.flush()  # Get the ID
            
            # Add all users to the conversation
            for user in users:
                participant = ConversationParticipant(
                    conversation_id=conv.id,
                    user_id=user.id,
                    joined_at=timestamp
                )
                db.session.add(participant)
            
            db.session.commit()
            logging.debug(f"Conversation created successfully with ID: {conv.id}")
            return conv.id
        except Exception as e:
            logging.error(f"Error creating conversation: {e}")
            try:
                db.session.rollback()
            except Exception as e:
                logging.error(f"Rollback failed: {e}")
            return None

    def addUserToConversation(self, conversation_id: int, username: str) -> bool:
        """
        Add a user to an existing conversation. If it's a direct chat, convert it to a group chat.
        
        :param conversation_id: The ID of the conversation.
        :param username: The username to add.
        :return: True if successful, False otherwise.
        """
        try:
            # Check if user exists
            user = User.query.filter_by(username=username).first()
            if not user:
                logging.error(f"User {username} is not registered!")
                return False
            
            # Check if conversation exists
            conv = Conversation.query.get(conversation_id)
            if not conv:
                logging.error(f"Conversation {conversation_id} does not exist!")
                return False
            
            # Check if user is already in the conversation
            existing = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id,
                user_id=user.id
            ).first()
            if existing:
                logging.warning(f"User {username} is already in conversation {conversation_id}!")
                return True
            
            # Check current participant count
            participant_count = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id
            ).count()
            
            if participant_count >= 16:
                logging.error(f"Cannot add user: conversation {conversation_id} already has maximum participants (16)")
                return False
            
            # If it's a direct chat, convert to group chat
            if not conv.is_group_chat and participant_count == 2:
                conv.is_group_chat = True
                logging.info(f"Converting conversation {conversation_id} from direct to group chat")
            
            # Add user to conversation
            from utils import get_utc_timestamp
            timestamp = get_utc_timestamp()
            
            participant = ConversationParticipant(
                conversation_id=conversation_id,
                user_id=user.id,
                joined_at=timestamp
            )
            db.session.add(participant)
            db.session.commit()
            
            logging.debug(f"Added {username} to conversation {conversation_id} successfully.")
            return True
        except Exception as e:
            logging.error(f"Error adding {username} to conversation {conversation_id}: {e}")
            db.session.rollback()
            return False
    
    def removeUserFromConversation(self, conversation_id: int, username: str) -> bool:
        """
        Remove a user from an existing conversation.
        
        :param conversation_id: The ID of the conversation.
        :param username: The username to remove.
        :return: True if successful, False otherwise.
        """
        try:
            # Check if user exists
            user = User.query.filter_by(username=username).first()
            if not user:
                logging.error(f"User {username} is not registered!")
                return False
            
            # Check if conversation exists
            conv = Conversation.query.get(conversation_id)
            if not conv:
                logging.error(f"Conversation {conversation_id} does not exist!")
                return False
            
            # Check if it's a group chat (can't remove from direct chat)
            if not conv.is_group_chat:
                logging.error(f"Cannot remove user from direct chat {conversation_id}")
                return False
            
            # Check if user is in the conversation
            participant = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id,
                user_id=user.id
            ).first()
            
            if not participant:
                logging.warning(f"User {username} is not in conversation {conversation_id}!")
                return False
            
            # Check if removing would leave less than 3 members (minimum for group)
            participant_count = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id
            ).count()
            
            if participant_count <= 3:
                logging.error(f"Cannot remove user: conversation {conversation_id} would have less than 3 members")
                return False
            
            # Remove the participant
            db.session.delete(participant)
            db.session.commit()
            
            logging.debug(f"Removed {username} from conversation {conversation_id} successfully.")
            return True
        except Exception as e:
            logging.error(f"Error removing {username} from conversation {conversation_id}: {e}")
            db.session.rollback()
            return False

    def appendMessage(self, conversation_id: int, sender_username: str, message: str, message_counter: Optional[int] = None) -> bool:
        """
        Append a new message to a conversation.
        
        :param conversation_id: The ID of the conversation.
        :param sender_username: The username of the sender.
        :param message: The message to append (should be encrypted).
        :return: True on success, False on failure.
        """
        if not message:
            logging.error("Empty message provided.")
            return False
        
        try:
            # Get sender
            sender = User.query.filter_by(username=sender_username).first()
            if not sender:
                logging.error(f"Sender {sender_username} not found!")
                return False
            
            # Verify conversation exists and user is a participant
            participant = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id,
                user_id=sender.id
            ).first()
            
            if not participant:
                logging.error(f"User {sender_username} is not a participant in conversation {conversation_id}")
                return False
            
            from utils import get_utc_timestamp
            timestamp = get_utc_timestamp()
            
            # Get message counter if not provided
            if message_counter is None:
                message_counter = self.getNextMessageCounter(conversation_id)
            
            msg = Message(
                conversation_id=conversation_id,
                sender_id=sender.id,
                message=message,
                timestamp=timestamp,
                message_counter=message_counter
            )
            db.session.add(msg)
            
            # Update last_message_at for the conversation
            conv = Conversation.query.get(conversation_id)
            conv.last_message_at = timestamp
            
            db.session.commit()
            logging.debug(f"Message appended to conversation {conversation_id} successfully.")
            return True
        except Exception as e:
            logging.error(f"Error appending message to conversation {conversation_id}: {e}")
            db.session.rollback()
            return False

    def updateUserTimezone(self, username: str, timezone: str) -> bool:
        """Update user's timezone."""
        try:
            user = User.query.filter_by(username=username).first()
            if user:
                user.timezone = timezone
                db.session.commit()
                return True
            return False
        except Exception as e:
            logging.error(f"Error updating timezone for {username}: {e}")
            db.session.rollback()
            return False

    def getChatParticipants(self, conversation_id: int) -> Optional[List[Dict]]:
        """
        Get all participants in a conversation.
        
        :param conversation_id: The ID of the conversation.
        :return: List of participant dictionaries with user info.
        """
        try:
            participants = []
            conv_participants = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id
            ).all()
            
            for cp in conv_participants:
                participants.append({
                    'id': cp.user.id,
                    'username': cp.user.username,
                    'joined_at': cp.joined_at
                })
            
            return participants
        except Exception as e:
            logging.error(f"Error getting participants for conversation {conversation_id}: {e}")
            return None

    def updateChatName(self, conversation_id: int, name: str) -> bool:
        """
        Update the name of a group chat.
        
        :param conversation_id: The ID of the conversation.
        :param name: The new name for the chat.
        :return: True if successful, False otherwise.
        """
        try:
            conv = Conversation.query.get(conversation_id)
            
            if not conv:
                logging.error(f"Conversation {conversation_id} not found")
                return False
            
            if not conv.is_group_chat:
                logging.error(f"Cannot rename direct chat {conversation_id}")
                return False
            
            # Update the name
            conv.name = name
            db.session.commit()
            
            logging.debug(f"Updated name for conversation {conversation_id} to '{name}'")
            return True
        except Exception as e:
            logging.error(f"Error updating chat name: {e}")
            db.session.rollback()
            return False

    def getDirectChatId(self, username1: str, username2: str) -> Optional[int]:
        """
        Get the ID of a direct chat between two users.
        
        :param username1: First username.
        :param username2: Second username.
        :return: The conversation ID if found, None otherwise.
        """
        try:
            user1 = User.query.filter_by(username=username1).first()
            user2 = User.query.filter_by(username=username2).first()
            
            if not user1 or not user2:
                return None
            
            user_ids = [user1.id, user2.id]
            
            # Find direct conversation between these two users
            conv = db.session.query(Conversation).join(
                ConversationParticipant,
                Conversation.id == ConversationParticipant.conversation_id
            ).filter(
                Conversation.is_group_chat == False,
                ConversationParticipant.user_id.in_(user_ids)
            ).group_by(Conversation.id).having(
                func.count(ConversationParticipant.user_id) == 2
            ).first()
            
            if conv:
                # Verify it only has these two users
                participant_count = ConversationParticipant.query.filter_by(
                    conversation_id=conv.id
                ).count()
                
                if participant_count == 2:
                    return conv.id
                    
            return None
        except Exception as e:
            logging.error(f"Error getting direct chat ID between {username1} and {username2}: {e}")
            return None
