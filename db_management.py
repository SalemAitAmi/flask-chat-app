#!/usr/bin/python3
"""
Database layer for the chat application (SQLAlchemy).

Ownership (docs/ARCHITECTURE.md §2, docs/KEY-LIFECYCLE.md §3):
  * The server stores opaque ciphertext (message envelopes, commit bodies), public
    key material, membership and the conversation creator. It never sees a secret.
  * The server is authoritative for ORDERING: per-chat message `seq` and the
    per-conversation epoch counter (compare-and-set in `commitEpoch`).
  * Membership is mirrored from the signed commit log: the participant table is
    mutated only inside `commitEpoch` (or at creation). Only the creator may add
    or remove members; 2 members = direct chat, 3+ = group chat.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import desc, func
from werkzeug.security import generate_password_hash

db = SQLAlchemy()

MAX_MEMBERS = 16
MIN_MEMBERS = 2          # removing below this is refused
GROUP_THRESHOLD = 3      # ≥ 3 members is a group chat; 2 is a direct chat
COMMIT_TYPES = ('create', 'add', 'remove', 'update')


def _now() -> int:
    return int(datetime.now(timezone.utc).timestamp())


# ============================================================================
# MODELS
# ============================================================================

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password = db.Column(db.String(256), nullable=False)
    timezone = db.Column(db.String(64), nullable=False, default='UTC')
    created_at = db.Column(db.Integer, default=_now)
    passphrase_salt = db.Column(db.LargeBinary, nullable=False)   # returned only to its owner
    identity_key = db.Column(db.String(64), nullable=False)       # X25519 public, hex
    signing_key = db.Column(db.String(64), nullable=False)        # Ed25519 public, hex


class SignedPreKey(db.Model):
    __tablename__ = 'signed_prekeys'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    key_id = db.Column(db.Integer, nullable=False)
    public_key = db.Column(db.String(64), nullable=False)
    signature = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.Integer, default=_now)
    __table_args__ = (db.UniqueConstraint('user_id', 'key_id', name='uq_signed_prekey'),)


class OneTimePreKey(db.Model):
    __tablename__ = 'onetime_prekeys'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    key_id = db.Column(db.Integer, nullable=False)
    public_key = db.Column(db.String(64), nullable=False)
    signature = db.Column(db.String(128), nullable=False)
    claimed_by = db.Column(db.String(64), index=True)   # NULL = available
    claimed_at = db.Column(db.Integer)
    created_at = db.Column(db.Integer, default=_now)
    __table_args__ = (db.UniqueConstraint('user_id', 'key_id', name='uq_onetime_prekey'),)


class Conversation(db.Model):
    __tablename__ = 'conversations'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.Text)
    is_group_chat = db.Column(db.Boolean, default=False, nullable=False)   # derived: participant count ≥ 3
    creator_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    created_at = db.Column(db.Integer, nullable=False)
    last_message_at = db.Column(db.Integer, index=True)
    creator = db.relationship('User', foreign_keys=[creator_id])
    messages = db.relationship('Message', backref='conversation', lazy='dynamic', cascade='all, delete-orphan')
    participants = db.relationship('ConversationParticipant', backref='conversation', lazy='dynamic', cascade='all, delete-orphan')
    epochs = db.relationship('GroupEpoch', backref='conversation', lazy='dynamic', cascade='all, delete-orphan')


class ConversationParticipant(db.Model):
    __tablename__ = 'conversation_participants'
    conversation_id = db.Column(db.Integer, db.ForeignKey('conversations.id'), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), primary_key=True, index=True)
    joined_at = db.Column(db.Integer, default=_now)
    user = db.relationship('User')


class Message(db.Model):
    __tablename__ = 'messages'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    conversation_id = db.Column(db.Integer, db.ForeignKey('conversations.id'), nullable=False, index=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    seq = db.Column(db.Integer, nullable=False)          # server-assigned, per conversation
    envelope = db.Column(db.Text, nullable=False)        # opaque JSON envelope (ciphertext)
    timestamp = db.Column(db.Integer, default=_now, index=True)
    sender = db.relationship('User')
    __table_args__ = (db.UniqueConstraint('conversation_id', 'seq', name='uq_message_seq'),)

    def to_dict(self) -> Dict:
        return {'id': self.id, 'seq': self.seq, 'sender': self.sender.username,
                'sender_id': self.sender_id, 'envelope': self.envelope, 'timestamp': self.timestamp}


class GroupEpoch(db.Model):
    """One signed TBGDH v2 commit. `body` is stored verbatim (it is what was signed)."""
    __tablename__ = 'group_epochs'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    conversation_id = db.Column(db.Integer, db.ForeignKey('conversations.id'), nullable=False, index=True)
    epoch = db.Column(db.Integer, nullable=False)
    committer_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    commit_type = db.Column(db.String(16), nullable=False)
    target_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    body = db.Column(db.Text, nullable=False)
    signature = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.Integer, default=_now)
    committer = db.relationship('User', foreign_keys=[committer_id])
    target = db.relationship('User', foreign_keys=[target_id])
    __table_args__ = (db.UniqueConstraint('conversation_id', 'epoch', name='uq_group_epoch'),)

    def to_dict(self) -> Dict:
        return {'epoch': self.epoch, 'committer': self.committer.username, 'type': self.commit_type,
                'target': self.target.username if self.target else None,
                'body': self.body, 'signature': self.signature, 'created_at': self.created_at}


# ============================================================================
# FACADE
# ============================================================================

class ChatDatabase:
    def __init__(self, database_name: str):
        self.database_name = database_name

    def createTables(self):
        db.create_all()

    # ---------------------------------------------------------------- users
    def addUser(self, username: str, password: str, passphrase_salt: bytes, identity_key: str,
                signing_key: str, signed_pre_key: Dict, one_time_pre_keys: List[Dict]) -> Tuple[bool, str]:
        """Create a user with its complete initial public key material in ONE transaction.
        Returns (ok, reason) with reason in {'ok', 'exists', 'error'}."""
        try:
            if User.query.filter_by(username=username).first():
                return False, 'exists'
            user = User(username=username, password=generate_password_hash(password),
                        passphrase_salt=passphrase_salt, identity_key=identity_key, signing_key=signing_key)
            db.session.add(user)
            db.session.flush()
            db.session.add(SignedPreKey(user_id=user.id, key_id=signed_pre_key['key_id'],
                                        public_key=signed_pre_key['public_key'], signature=signed_pre_key['signature']))
            for k in one_time_pre_keys:
                db.session.add(OneTimePreKey(user_id=user.id, key_id=k['key_id'],
                                             public_key=k['public_key'], signature=k['signature']))
            db.session.commit()
            return True, 'ok'
        except Exception:
            logging.exception(f"addUser {username} failed")
            db.session.rollback()
            return False, 'error'

    def getUser(self, username: str) -> Optional[Dict]:
        u = User.query.filter_by(username=username).first()
        if not u:
            return None
        return {'id': u.id, 'username': u.username, 'password': u.password, 'timezone': u.timezone}

    def getAllUsernames(self) -> List[str]:
        return [u.username for u in User.query.order_by(User.username).all()]

    def updateUserTimezone(self, username: str, tz: str) -> bool:
        u = User.query.filter_by(username=username).first()
        if not u:
            return False
        u.timezone = tz
        db.session.commit()
        return True

    def getPassphraseSalt(self, username: str) -> Optional[bytes]:
        u = User.query.filter_by(username=username).first()
        return u.passphrase_salt if u else None

    # ------------------------------------------------------------- pre-keys
    def _currentSignedPreKey(self, user_id: int) -> Optional[SignedPreKey]:
        return SignedPreKey.query.filter_by(user_id=user_id).order_by(desc(SignedPreKey.key_id)).first()

    def getPublicKeys(self, username: str) -> Optional[Dict]:
        """Directory record: identity + signing key + current signed pre-key. No OTPK (see claimPreKeyBundle)."""
        u = User.query.filter_by(username=username).first()
        if not u:
            return None
        spk = self._currentSignedPreKey(u.id)
        return {
            'username': u.username, 'identity_key': u.identity_key, 'signing_key': u.signing_key,
            'signed_pre_key': ({'key_id': spk.key_id, 'public_key': spk.public_key, 'signature': spk.signature,
                                'created_at': spk.created_at} if spk else None)
        }

    def claimPreKeyBundle(self, username: str, claimer: str) -> Optional[Dict]:
        """Directory record plus ONE one-time pre-key, atomically marked as claimed
        (the server's single active pre-key responsibility, KEY-LIFECYCLE.md §1)."""
        record = self.getPublicKeys(username)
        if not record:
            return None
        u = User.query.filter_by(username=username).first()
        record['one_time_pre_key'] = None
        for _ in range(3):
            row = OneTimePreKey.query.filter_by(user_id=u.id, claimed_by=None).order_by(OneTimePreKey.key_id).first()
            if not row:
                break
            updated = OneTimePreKey.query.filter_by(id=row.id, claimed_by=None).update(
                {'claimed_by': claimer, 'claimed_at': _now()})
            db.session.commit()
            if updated == 1:
                record['one_time_pre_key'] = {'key_id': row.key_id, 'public_key': row.public_key, 'signature': row.signature}
                break
        return record

    def getPreKeyStatus(self, username: str) -> Optional[Dict]:
        u = User.query.filter_by(username=username).first()
        if not u:
            return None
        spk = self._currentSignedPreKey(u.id)
        unclaimed = OneTimePreKey.query.filter_by(user_id=u.id, claimed_by=None).count()
        max_key = db.session.query(func.max(OneTimePreKey.key_id)).filter_by(user_id=u.id).scalar()
        return {'signed_prekey_id': spk.key_id if spk else None,
                'signed_prekey_created_at': spk.created_at if spk else None,
                'unclaimed_onetime_count': unclaimed,
                'next_onetime_key_id': (max_key or 0) + 1}

    def addSignedPreKey(self, username: str, record: Dict) -> bool:
        u = User.query.filter_by(username=username).first()
        if not u:
            return False
        try:
            current = self._currentSignedPreKey(u.id)
            if current and record['key_id'] <= current.key_id:
                return False   # ids are client-owned and must increase
            db.session.add(SignedPreKey(user_id=u.id, key_id=record['key_id'],
                                        public_key=record['public_key'], signature=record['signature']))
            db.session.flush()
            for old in SignedPreKey.query.filter_by(user_id=u.id).order_by(desc(SignedPreKey.key_id)).offset(3).all():
                db.session.delete(old)
            db.session.commit()
            return True
        except Exception as e:
            logging.error(f"addSignedPreKey {username}: {e}")
            db.session.rollback()
            return False

    def addOneTimePreKeys(self, username: str, records: List[Dict]) -> int:
        u = User.query.filter_by(username=username).first()
        if not u:
            return 0
        added = 0
        try:
            existing = {k.key_id for k in OneTimePreKey.query.filter_by(user_id=u.id).all()}
            for r in records:
                if r['key_id'] in existing:
                    continue
                db.session.add(OneTimePreKey(user_id=u.id, key_id=r['key_id'],
                                             public_key=r['public_key'], signature=r['signature']))
                existing.add(r['key_id'])
                added += 1
            db.session.commit()
        except Exception as e:
            logging.error(f"addOneTimePreKeys {username}: {e}")
            db.session.rollback()
            return 0
        return added

    # -------------------------------------------------------- conversations
    def _participantUsers(self, conv: Conversation) -> List[User]:
        return [cp.user for cp in conv.participants.all()]

    def _conversationDict(self, conv: Conversation) -> Dict:
        return {
            'id': conv.id, 'type': 'group' if conv.is_group_chat else 'direct', 'name': conv.name,
            'creator': conv.creator.username, 'created_at': conv.created_at, 'last_message_at': conv.last_message_at,
            'participants': [{'id': p.id, 'username': p.username} for p in self._participantUsers(conv)],
            'current_epoch': self.getCurrentEpoch(conv.id)
        }

    def createConversation(self, creator: str, usernames: List[str]) -> Tuple[Optional[int], bool]:
        """Returns (chat_id, created). Two participants reuse an existing direct chat between them."""
        names = list(dict.fromkeys([creator] + list(usernames)))
        if len(names) < MIN_MEMBERS or len(names) > MAX_MEMBERS:
            return None, False
        users = []
        for n in names:
            u = User.query.filter_by(username=n).first()
            if not u:
                logging.error(f"createConversation: unknown user {n}")
                return None, False
            users.append(u)
        try:
            if len(users) == 2:
                existing = self._findDirectChat(users[0].id, users[1].id)
                if existing:
                    return existing, False
            now = _now()
            conv = Conversation(is_group_chat=len(users) >= GROUP_THRESHOLD, creator_id=users[0].id, created_at=now)
            db.session.add(conv)
            db.session.flush()
            for u in users:
                db.session.add(ConversationParticipant(conversation_id=conv.id, user_id=u.id, joined_at=now))
            db.session.commit()
            return conv.id, True
        except Exception as e:
            logging.error(f"createConversation: {e}")
            db.session.rollback()
            return None, False

    def _findDirectChat(self, uid1: int, uid2: int) -> Optional[int]:
        rows = db.session.query(ConversationParticipant.conversation_id).join(
            Conversation, Conversation.id == ConversationParticipant.conversation_id
        ).filter(Conversation.is_group_chat == False,   # noqa: E712
                 ConversationParticipant.user_id.in_([uid1, uid2])
                 ).group_by(ConversationParticipant.conversation_id
                            ).having(func.count(ConversationParticipant.user_id) == 2).all()
        return rows[0][0] if rows else None

    def isParticipant(self, chat_id: int, username: str) -> bool:
        u = User.query.filter_by(username=username).first()
        if not u:
            return False
        return ConversationParticipant.query.filter_by(conversation_id=chat_id, user_id=u.id).first() is not None

    def getChatSummaries(self, username: str) -> List[Dict]:
        """Chat list with only the LAST message per chat (no history loads)."""
        u = User.query.filter_by(username=username).first()
        if not u:
            return []
        convs = db.session.query(Conversation).join(
            ConversationParticipant, Conversation.id == ConversationParticipant.conversation_id
        ).filter(ConversationParticipant.user_id == u.id).order_by(
            desc(func.coalesce(Conversation.last_message_at, Conversation.created_at))).all()
        out = []
        for conv in convs:
            last = conv.messages.order_by(desc(Message.seq)).first()
            data = self._conversationDict(conv)
            data['last_message'] = last.to_dict() if last else None
            out.append(data)
        return out

    def getChat(self, chat_id: int, include_messages: bool = True) -> Optional[Dict]:
        conv = Conversation.query.get(chat_id)
        if not conv:
            return None
        data = self._conversationDict(conv)
        data['messages'] = [m.to_dict() for m in conv.messages.order_by(Message.seq).all()] if include_messages else []
        return data

    def updateChatName(self, chat_id: int, name: str) -> bool:
        conv = Conversation.query.get(chat_id)
        if not conv or not conv.is_group_chat:
            return False
        conv.name = name or None
        db.session.commit()
        return True

    # ------------------------------------------------------------- messages
    def appendMessage(self, chat_id: int, sender_username: str, envelope_json: str) -> Optional[Dict]:
        sender = User.query.filter_by(username=sender_username).first()
        conv = Conversation.query.get(chat_id)
        if not sender or not conv:
            return None
        try:
            seq = (db.session.query(func.max(Message.seq)).filter_by(conversation_id=chat_id).scalar() or 0) + 1
            ts = _now()
            msg = Message(conversation_id=chat_id, sender_id=sender.id, seq=seq, envelope=envelope_json, timestamp=ts)
            db.session.add(msg)
            conv.last_message_at = ts
            db.session.commit()
            return {'id': msg.id, 'seq': seq, 'timestamp': ts}
        except Exception as e:
            logging.error(f"appendMessage {chat_id}: {e}")
            db.session.rollback()
            return None

    # --------------------------------------------------------------- epochs
    def getCurrentEpoch(self, chat_id: int) -> Optional[int]:
        return db.session.query(func.max(GroupEpoch.epoch)).filter_by(conversation_id=chat_id).scalar()

    def getEpochs(self, chat_id: int, since: int = 0) -> List[Dict]:
        rows = GroupEpoch.query.filter(GroupEpoch.conversation_id == chat_id,
                                       GroupEpoch.epoch >= since).order_by(GroupEpoch.epoch).all()
        return [r.to_dict() for r in rows]

    def commitEpoch(self, chat_id: int, committer: str, body: Dict, body_str: str,
                    signature: str) -> Tuple[int, Dict]:
        """
        Append a commit (compare-and-set on epoch) and mirror the membership change into the
        participant table in the same transaction. Rules: TBGDH-PROTOCOL.md §9.
        Returns (http_status, payload).
        """
        conv = Conversation.query.get(chat_id)
        if not conv:
            return 404, {'status': 'ERROR', 'message': 'Chat not found'}
        committer_user = User.query.filter_by(username=committer).first()
        names = {p.username for p in self._participantUsers(conv)}
        creator = conv.creator.username
        if committer not in names:
            return 403, {'status': 'FORBIDDEN', 'message': 'Committer is not a participant'}
        current = self.getCurrentEpoch(chat_id)
        expected = 0 if current is None else current + 1
        if body.get('epoch') != expected:
            return 409, {'status': 'CONFLICT', 'message': 'Epoch conflict', 'current_epoch': current}
        if body.get('groupId') != str(chat_id) or body.get('committer') != committer:
            return 400, {'status': 'BAD', 'message': 'Commit does not match chat/committer'}
        ctype = body.get('type')
        target = body.get('target')
        leaves = body.get('leaves') or []
        if ctype not in COMMIT_TYPES:
            return 400, {'status': 'BAD', 'message': 'Unknown commit type'}
        if ctype in ('create', 'add', 'remove') and committer != creator:
            return 403, {'status': 'FORBIDDEN', 'message': 'Only the conversation creator can set up or change membership'}
        target_user = None
        try:
            if ctype == 'create':
                if current is not None:
                    return 409, {'status': 'CONFLICT', 'message': 'Conversation already set up', 'current_epoch': current}
                if {l.get('owner') for l in leaves} != names or len(leaves) != len(names) or target is not None:
                    return 400, {'status': 'BAD', 'message': 'Create must cover exactly the participants'}
            elif ctype == 'add':
                target_user = User.query.filter_by(username=target).first()
                if not target_user or target in names:
                    return 400, {'status': 'BAD', 'message': 'Invalid add target'}
                if len(names) >= MAX_MEMBERS:
                    return 400, {'status': 'BAD', 'message': f'Conversation is full ({MAX_MEMBERS})'}
                if len(leaves) != 1 or leaves[0].get('owner') != target:
                    return 400, {'status': 'BAD', 'message': 'Add must carry exactly the target leaf'}
                db.session.add(ConversationParticipant(conversation_id=chat_id, user_id=target_user.id, joined_at=_now()))
            elif ctype == 'remove':
                target_user = User.query.filter_by(username=target).first()
                if not target_user or target not in names or target == committer:
                    return 400, {'status': 'BAD', 'message': 'Invalid remove target'}
                if len(names) - 1 < MIN_MEMBERS:
                    return 400, {'status': 'BAD', 'message': f'A conversation needs at least {MIN_MEMBERS} members'}
                ConversationParticipant.query.filter_by(conversation_id=chat_id, user_id=target_user.id).delete()
            elif target is not None or leaves:
                return 400, {'status': 'BAD', 'message': 'Update carries no membership change'}
            db.session.flush()
            count = ConversationParticipant.query.filter_by(conversation_id=chat_id).count()
            conv.is_group_chat = count >= GROUP_THRESHOLD     # promotion / demotion
            db.session.add(GroupEpoch(conversation_id=chat_id, epoch=expected, committer_id=committer_user.id,
                                      commit_type=ctype, target_id=target_user.id if target_user else None,
                                      body=body_str, signature=signature))
            db.session.commit()
        except Exception as e:
            logging.error(f"commitEpoch {chat_id}: {e}")
            db.session.rollback()
            return 409, {'status': 'CONFLICT', 'message': 'Epoch conflict'}
        conv = Conversation.query.get(chat_id)
        return 200, {'status': 'OK', 'epoch': expected, 'type': ctype, 'target': target,
                     'kind': 'group' if conv.is_group_chat else 'direct',
                     'participants': [{'id': p.id, 'username': p.username} for p in self._participantUsers(conv)]}