#!/usr/bin/python3
"""
Database management module for Flask Chat Application.

This module provides database operations using SQLAlchemy ORM.
Handles user management, conversation management, and message storage.
"""

import logging
from werkzeug.security import generate_password_hash
from datetime import datetime
from typing import List, Dict, Optional
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func, desc


db = SQLAlchemy()


# ============================================================================
# DATABASE MODELS
# ============================================================================

class User(db.Model):
    """User model for authentication and profile data."""
    __tablename__ = 'user_table'
    
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(256), unique=True, nullable=False, index=True)
    password = db.Column(db.String(256), nullable=False)
    timezone = db.Column(db.String(64), nullable=False, default='UTC')
    created_at = db.Column(db.Integer, default=lambda: int(datetime.now().timestamp()))
    
    public_key_bundle = db.Column(db.Text)
    passphrase_salt = db.Column(db.LargeBinary)
    
    sent_messages = db.relationship('Message', backref='sender', lazy='dynamic', foreign_keys='Message.sender_id')
    conversations = db.relationship('ConversationParticipant', backref='user', lazy='dynamic')

    def to_dict(self):
        """Convert user to dictionary."""
        return {
            'id': self.id,
            'username': self.username,
            'password': self.password,
            'timezone': self.timezone,
            'created_at': self.created_at
        }


class Conversation(db.Model):
    """Conversation model for chat sessions."""
    __tablename__ = 'conversations'
    
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.Text)
    is_group_chat = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.Integer, nullable=False)
    last_message_at = db.Column(db.Integer, index=True)
    
    salt_nonce = db.Column(db.LargeBinary)
    
    messages = db.relationship('Message', backref='conversation', lazy='dynamic', cascade='all, delete-orphan')
    participants = db.relationship('ConversationParticipant', backref='conversation', lazy='dynamic', cascade='all, delete-orphan')

    def to_dict(self):
        """Convert conversation to dictionary."""
        return {
            'id': self.id,
            'name': self.name,
            'is_group_chat': self.is_group_chat,
            'created_at': self.created_at,
            'last_message_at': self.last_message_at
        }


class ConversationParticipant(db.Model):
    """Model for chat participants (many-to-many relationship)."""
    __tablename__ = 'conversation_participants'
    
    conversation_id = db.Column(db.Integer, db.ForeignKey('conversations.id'), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user_table.id'), primary_key=True)
    joined_at = db.Column(db.Integer, default=lambda: int(datetime.now().timestamp()))
    
    __table_args__ = (
        db.Index('idx_participant_userid', 'user_id'),
        db.Index('idx_participant_convid', 'conversation_id'),
    )


class Message(db.Model):
    """Model for encrypted chat messages."""
    __tablename__ = 'messages'
    
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    conversation_id = db.Column(db.Integer, db.ForeignKey('conversations.id'), nullable=False, index=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('user_table.id'), nullable=False)
    message = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.Integer, default=lambda: int(datetime.now().timestamp()), index=True)
    message_counter = db.Column(db.Integer, nullable=False, default=0)
    
    __table_args__ = (
        db.Index('idx_msg_convid_time', 'conversation_id', 'timestamp'),
    )

    def to_dict(self):
        """Convert message to dictionary."""
        return {
            'id': self.id,
            'conversation_id': self.conversation_id,
            'sender_id': self.sender_id,
            'sender': self.sender.username,
            'message': self.message,
            'timestamp': self.timestamp,
            'counter': self.message_counter
        }


# ============================================================================
# DATABASE CLASS
# ============================================================================

class ChatDatabase:
    """Database wrapper class for chat operations using SQLAlchemy."""

    def __init__(self, database_name):
        """
        Initialize the database connection wrapper.
        
        Args:
            database_name: Name of the SQLite database file
        """
        self.database_name = database_name

    # ========================================================================
    # DATABASE INITIALIZATION
    # ========================================================================
        
    def createTables(self):
        """Create all necessary database tables."""
        try:
            db.create_all()
            logging.info("Database tables created successfully.")
        except Exception as e:
            logging.error(f"Error creating tables: {e}")
            
    def createIndexes(self):
        """Create database indexes for performance optimization."""
        logging.info("Database indexes created successfully.")

    # ========================================================================
    # HELPER METHODS
    # ========================================================================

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
            
            participants = []
            for cp in conv.participants:
                participants.append({
                    'id': cp.user.id,
                    'username': cp.user.username
                })
            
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
            
            participants = []
            for cp in conv.participants:
                participants.append({
                    'id': cp.user.id,
                    'username': cp.user.username,
                    'joined_at': cp.joined_at
                })
            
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

    # ========================================================================
    # USER MANAGEMENT
    # ========================================================================

    def addUser(self, username: str, password: str) -> bool:
        """
        Add a new user to the database.

        Args:
            username: The username to add
            password: The plaintext password (will be hashed)

        Returns:
            True if successful, False if user exists or error occurs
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
        Fetch a user record from the database.

        Args:
            username: The username to fetch

        Returns:
            User record as dictionary if found, None otherwise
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
        Retrieve all users from the database.

        Returns:
            List of user records as dictionaries, or None on error
        """
        try:
            users = User.query.all()
            return [{'id': u.id, 'username': u.username, 'timezone': u.timezone, 'created_at': u.created_at} 
                   for u in users]
        except Exception as e:
            logging.error(f"Error fetching all users: {e}")
            return None

    def updateUserTimezone(self, username: str, timezone: str) -> bool:
        """
        Update user's timezone preference.

        Args:
            username: The username to update
            timezone: The timezone string

        Returns:
            True if successful, False otherwise
        """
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

    # ========================================================================
    # E2E ENCRYPTION METHODS
    # ========================================================================

    def setUserPublicKeyBundle(self, username: str, public_key_bundle_json: str, passphrase_salt: bytes) -> bool:
        """
        Store a user's public key bundle and passphrase salt.

        Args:
            username: The username
            public_key_bundle_json: JSON serialized public key bundle
            passphrase_salt: Salt for passphrase-based key derivation

        Returns:
            True if successful, False otherwise
        """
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
        """
        Get a user's public key bundle JSON.

        Args:
            username: The username

        Returns:
            JSON serialized public key bundle, or None if not found
        """
        try:
            user = User.query.filter_by(username=username).first()
            if user and user.public_key_bundle:
                return user.public_key_bundle
            return None
        except Exception as e:
            logging.error(f"Error getting public key bundle for {username}: {e}")
            return None
    
    def getUserPassphraseSalt(self, username: str) -> Optional[bytes]:
        """
        Get a user's passphrase salt.

        Args:
            username: The username

        Returns:
            Passphrase salt bytes, or None if not found
        """
        try:
            user = User.query.filter_by(username=username).first()
            if user and user.passphrase_salt:
                return user.passphrase_salt
            return None
        except Exception as e:
            logging.error(f"Error getting passphrase salt for {username}: {e}")
            return None
    
    def setChatSaltNonce(self, conversation_id: int, salt_nonce: bytes) -> bool:
        """
        Set the salt nonce for a conversation.

        Args:
            conversation_id: The conversation ID
            salt_nonce: Salt nonce bytes for encryption

        Returns:
            True if successful, False otherwise
        """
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
        """
        Get the salt nonce for a conversation.

        Args:
            conversation_id: The conversation ID

        Returns:
            Salt nonce bytes, or None if not found
        """
        try:
            conv = Conversation.query.get(conversation_id)
            if conv and conv.salt_nonce:
                return conv.salt_nonce
            return None
        except Exception as e:
            logging.error(f"Error getting salt nonce for conversation {conversation_id}: {e}")
            return None
    
    def getNextMessageCounter(self, conversation_id: int) -> int:
        """
        Get the next message counter for a conversation.

        Args:
            conversation_id: The conversation ID

        Returns:
            Next message counter value (0 if no messages)
        """
        try:
            last_message = Message.query.filter_by(conversation_id=conversation_id).order_by(Message.message_counter.desc()).first()
            if last_message:
                return last_message.message_counter + 1
            else:
                return 0
        except Exception as e:
            logging.error(f"Error getting next message counter for conversation {conversation_id}: {e}")
            return 0

    # ========================================================================
    # CONVERSATION MANAGEMENT
    # ========================================================================

    def getChat(self, chat_id: int) -> Optional[Dict]:
        """
        Get a complete chat by its ID.
        
        Args:
            chat_id: The ID of the chat to retrieve

        Returns:
            Dictionary containing entire chat data or None if not found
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
        
        Args:
            username: The username to get chats for

        Returns:
            List of chat IDs or None if error
        """
        try:
            user = User.query.filter_by(username=username).first()
            if not user:
                return []
            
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
        
        Args:
            usernames: Variable number of usernames to include

        Returns:
            Conversation ID if created successfully, None otherwise
        """
        if len(usernames) < 2:
            logging.error("At least two users are required to create a conversation.")
            return None
        
        if len(usernames) > 16:
            logging.error("Cannot create conversation with more than 16 users.")
            return None
            
        try:
            users = []
            for username in usernames:
                user = User.query.filter_by(username=username).first()
                if not user:
                    logging.error(f"User {username} is not registered!")
                    return None
                users.append(user)
            
            users = list(set(users))
            user_ids = [u.id for u in users]
            
            if len(users) == 2:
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
                    participant_count = ConversationParticipant.query.filter_by(
                        conversation_id=existing_conv.id
                    ).count()
                    
                    if participant_count == 2:
                        logging.warning("Direct conversation already exists!")
                        return existing_conv.id
            
            is_group = len(users) > 2
            from utils import get_utc_timestamp
            timestamp = get_utc_timestamp()
            
            import secrets
            salt_nonce = secrets.token_bytes(32)
            
            conv = Conversation(
                is_group_chat=is_group,
                created_at=timestamp,
                salt_nonce=salt_nonce
            )
            db.session.add(conv)
            db.session.flush()
            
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
            except Exception:
                pass
            return None

    def addUserToConversation(self, conversation_id: int, username: str) -> bool:
        """
        Add a user to an existing conversation.
        
        Args:
            conversation_id: The ID of the conversation
            username: The username to add

        Returns:
            True if successful, False otherwise
        """
        try:
            user = User.query.filter_by(username=username).first()
            if not user:
                logging.error(f"User {username} is not registered!")
                return False
            
            conv = Conversation.query.get(conversation_id)
            if not conv:
                logging.error(f"Conversation {conversation_id} does not exist!")
                return False
            
            existing = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id,
                user_id=user.id
            ).first()
            if existing:
                logging.warning(f"User {username} is already in conversation {conversation_id}!")
                return True
            
            participant_count = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id
            ).count()
            
            if participant_count >= 16:
                logging.error(f"Cannot add user: conversation {conversation_id} already has maximum participants (16)")
                return False
            
            if not conv.is_group_chat and participant_count == 2:
                conv.is_group_chat = True
                logging.info(f"Converting conversation {conversation_id} from direct to group chat")
            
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
        
        Args:
            conversation_id: The ID of the conversation
            username: The username to remove

        Returns:
            True if successful, False otherwise
        """
        try:
            user = User.query.filter_by(username=username).first()
            if not user:
                logging.error(f"User {username} is not registered!")
                return False
            
            conv = Conversation.query.get(conversation_id)
            if not conv:
                logging.error(f"Conversation {conversation_id} does not exist!")
                return False
            
            if not conv.is_group_chat:
                logging.error(f"Cannot remove user from direct chat {conversation_id}")
                return False
            
            participant = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id,
                user_id=user.id
            ).first()
            
            if not participant:
                logging.warning(f"User {username} is not in conversation {conversation_id}!")
                return False
            
            participant_count = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id
            ).count()
            
            if participant_count <= 3:
                logging.error(f"Cannot remove user: conversation {conversation_id} would have less than 3 members")
                return False
            
            db.session.delete(participant)
            db.session.commit()
            
            logging.debug(f"Removed {username} from conversation {conversation_id} successfully.")
            return True
        except Exception as e:
            logging.error(f"Error removing {username} from conversation {conversation_id}: {e}")
            db.session.rollback()
            return False

    def updateChatName(self, conversation_id: int, name: str) -> bool:
        """
        Update the name of a group chat.
        
        Args:
            conversation_id: The ID of the conversation
            name: The new name for the chat

        Returns:
            True if successful, False otherwise
        """
        try:
            conv = Conversation.query.get(conversation_id)
            
            if not conv:
                logging.error(f"Conversation {conversation_id} not found")
                return False
            
            if not conv.is_group_chat:
                logging.error(f"Cannot rename direct chat {conversation_id}")
                return False
            
            conv.name = name
            db.session.commit()
            
            logging.debug(f"Updated name for conversation {conversation_id} to '{name}'")
            return True
        except Exception as e:
            logging.error(f"Error updating chat name: {e}")
            db.session.rollback()
            return False

    def getChatParticipants(self, conversation_id: int) -> Optional[List[Dict]]:
        """
        Get all participants in a conversation.
        
        Args:
            conversation_id: The ID of the conversation

        Returns:
            List of participant dictionaries with user info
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

    def getDirectChatId(self, username1: str, username2: str) -> Optional[int]:
        """
        Get the ID of a direct chat between two users.
        
        Args:
            username1: First username
            username2: Second username

        Returns:
            Conversation ID if found, None otherwise
        """
        try:
            user1 = User.query.filter_by(username=username1).first()
            user2 = User.query.filter_by(username=username2).first()
            
            if not user1 or not user2:
                return None
            
            user_ids = [user1.id, user2.id]
            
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
                participant_count = ConversationParticipant.query.filter_by(
                    conversation_id=conv.id
                ).count()
                
                if participant_count == 2:
                    return conv.id
                    
            return None
        except Exception as e:
            logging.error(f"Error getting direct chat ID between {username1} and {username2}: {e}")
            return None

    # ========================================================================
    # MESSAGE MANAGEMENT
    # ========================================================================

    def appendMessage(self, conversation_id: int, sender_username: str, message: str, message_counter: Optional[int] = None) -> bool:
        """
        Append a new message to a conversation.
        
        Args:
            conversation_id: The ID of the conversation
            sender_username: The username of the sender
            message: The message to append (should be encrypted)
            message_counter: Optional message counter for E2E encryption

        Returns:
            True on success, False on failure
        """
        if not message:
            logging.error("Empty message provided.")
            return False
        
        try:
            sender = User.query.filter_by(username=sender_username).first()
            if not sender:
                logging.error(f"Sender {sender_username} not found!")
                return False
            
            participant = ConversationParticipant.query.filter_by(
                conversation_id=conversation_id,
                user_id=sender.id
            ).first()
            
            if not participant:
                logging.error(f"User {sender_username} is not a participant in conversation {conversation_id}")
                return False
            
            from utils import get_utc_timestamp
            timestamp = get_utc_timestamp()
            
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
            
            conv = Conversation.query.get(conversation_id)
            conv.last_message_at = timestamp
            
            db.session.commit()
            logging.debug(f"Message appended to conversation {conversation_id} successfully.")
            return True
        except Exception as e:
            logging.error(f"Error appending message to conversation {conversation_id}: {e}")
            db.session.rollback()
            return False