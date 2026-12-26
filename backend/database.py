from contextlib import contextmanager
from datetime import datetime
import json
import os
import secrets
import threading

from sqlalchemy import Boolean, Column, Integer, String, Text, create_engine, event, or_
from sqlalchemy.orm import declarative_base, sessionmaker

if __package__:
    from .crypto_utils import (
        decrypt_private_key,
        encrypt_private_key,
        generate_ecc_keypair,
        hash_data_sha256,
    )
else:
    from crypto_utils import (
        decrypt_private_key,
        encrypt_private_key,
        generate_ecc_keypair,
        hash_data_sha256,
    )

_db_lock = threading.RLock()
Base = declarative_base()


class Record(dict):
    """Dict wrapper preserving TinyDB-style `.doc_id` attribute access."""

    @property
    def doc_id(self):
        return self.get('id')


class UserModel(Base):
    __tablename__ = 'users'

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(128), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    email = Column(String(256), nullable=False)
    full_name = Column(String(256), nullable=False)
    role = Column(String(64), nullable=False, index=True)
    organization = Column(String(256), nullable=True)
    phone = Column(String(64), nullable=True)
    address = Column(String(512), nullable=True)
    private_key = Column(Text, nullable=False)
    public_key = Column(Text, nullable=False)
    key_encrypted = Column(Boolean, default=True, nullable=False)
    key_version = Column(Integer, default=1, nullable=False)
    created_at = Column(String(64), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)


class UserKeyHistoryModel(Base):
    __tablename__ = 'user_key_history'

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(128), nullable=False, index=True)
    public_key = Column(Text, nullable=False)
    key_version = Column(Integer, nullable=False)
    rotated_at = Column(String(64), nullable=False)


class IPDocumentModel(Base):
    __tablename__ = 'ip_documents'

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(512), nullable=False)
    description = Column(Text, nullable=False)
    creator_username = Column(String(128), nullable=False, index=True)
    document_type = Column(String(128), nullable=False)
    keywords = Column(String(512), nullable=True)
    status = Column(String(64), default='draft', nullable=False, index=True)
    version = Column(Integer, default=1, nullable=False)
    created_at = Column(String(64), nullable=False)
    updated_at = Column(String(64), nullable=False)
    registrar_username = Column(String(128), nullable=True, index=True)
    owner_username = Column(String(128), nullable=True, index=True)
    registration_number = Column(String(128), nullable=True, unique=True, index=True)
    claim_code = Column(String(64), nullable=True)
    approval_payload = Column(Text, nullable=True)
    approval_signature = Column(Text, nullable=True)


class FileRecordModel(Base):
    __tablename__ = 'files'

    id = Column(Integer, primary_key=True, autoincrement=True)
    original_filename = Column(String(512), nullable=False)
    encrypted_filename = Column(String(512), nullable=False)
    ip_document_id = Column(Integer, nullable=False, index=True)
    uploader_username = Column(String(128), nullable=False)
    file_size = Column(Integer, nullable=False)
    file_hash = Column(String(128), nullable=True, index=True)
    uploader_signature = Column(Text, nullable=True)
    uploaded_at = Column(String(64), nullable=False)
    is_encrypted = Column(Boolean, default=True, nullable=False)


class SharedSecretModel(Base):
    __tablename__ = 'shared_secrets'

    id = Column(Integer, primary_key=True, autoincrement=True)
    from_username = Column(String(128), nullable=False, index=True)
    to_username = Column(String(128), nullable=False, index=True)
    secret_data = Column(Text, nullable=False)
    description = Column(String(512), nullable=True)
    created_at = Column(String(64), nullable=False)
    is_read = Column(Boolean, default=False, nullable=False)


class MessageModel(Base):
    __tablename__ = 'messages'

    id = Column(Integer, primary_key=True, autoincrement=True)
    from_username = Column(String(128), nullable=False, index=True)
    to_username = Column(String(128), nullable=False, index=True)
    subject = Column(String(512), nullable=False)
    content = Column(Text, nullable=False)
    related_document_id = Column(Integer, nullable=True)
    created_at = Column(String(64), nullable=False)
    is_read = Column(Boolean, default=False, nullable=False)


class OwnershipRecordModel(Base):
    __tablename__ = 'ownership'

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_document_id = Column(Integer, nullable=False, index=True)
    owner_username = Column(String(128), nullable=False)
    previous_owner = Column(String(128), nullable=True)
    transfer_reason = Column(Text, nullable=True)
    signature = Column(Text, nullable=True)
    signed_by = Column(String(128), nullable=True)
    payload = Column(Text, nullable=True)
    cosignature = Column(Text, nullable=True)
    cosigned_by = Column(String(128), nullable=True)
    prev_hash = Column(String(128), nullable=True)
    entry_hash = Column(String(128), nullable=True)
    transferred_at = Column(String(64), nullable=False)


class TransferRequestModel(Base):
    __tablename__ = 'transfer_requests'

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_document_id = Column(Integer, nullable=False, index=True)
    from_username = Column(String(128), nullable=False, index=True)
    to_username = Column(String(128), nullable=False, index=True)
    reason = Column(Text, nullable=False)
    initiator_signature = Column(Text, nullable=False)
    initiator_payload = Column(Text, nullable=False)
    status = Column(String(32), default='pending', nullable=False, index=True)
    created_at = Column(String(64), nullable=False)
    resolved_at = Column(String(64), nullable=True)


class ActivityLogModel(Base):
    __tablename__ = 'activity_log'

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(128), nullable=False, index=True)
    action = Column(String(128), nullable=False)
    details = Column(Text, nullable=False)
    ip_document_id = Column(Integer, nullable=True, index=True)
    prev_hash = Column(String(128), nullable=False)
    entry_hash = Column(String(128), nullable=False)
    timestamp = Column(String(64), nullable=False)


_DEFAULT_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
DB_PATH = os.environ.get('IP_DATA_DIR') or _DEFAULT_DATA_DIR
SYSTEM_KEYS_FILE = None
_engine = None
_SessionLocal = None


def _to_record(obj):
    if obj is None:
        return None
    return Record({col.name: getattr(obj, col.name) for col in obj.__table__.columns})


def _to_records(objs):
    return [_to_record(o) for o in objs]


def _read_or_create_secret_file(filename):
    secret_path = os.path.join(DB_PATH, filename)
    if os.path.exists(secret_path):
        with open(secret_path, 'r', encoding='utf-8') as f:
            value = f.read().strip()
            if value:
                return value
    value = secrets.token_hex(32)
    with open(secret_path, 'w', encoding='utf-8') as f:
        f.write(value)
    return value


def get_session_secret():
    """Return configured SESSION_SECRET or a persisted local instance secret."""
    with _db_lock:
        env_secret = os.environ.get('SESSION_SECRET')
        if env_secret:
            return env_secret
        return _read_or_create_secret_file('.session_secret')


def get_system_key_password():
    """Return key-wrapping secret from environment or persisted local key file."""
    with _db_lock:
        env_secret = os.environ.get('SYSTEM_KEY_SECRET') or os.environ.get('SESSION_SECRET')
        if env_secret:
            return env_secret
        return _read_or_create_secret_file('.master_key')


def _enable_sqlite_pragmas(dbapi_connection, _connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute('PRAGMA journal_mode=WAL')
    cursor.execute('PRAGMA synchronous=NORMAL')
    cursor.execute('PRAGMA busy_timeout=5000')
    cursor.close()


def configure_db(db_path=None):
    """Initialize or rebind SQLite/SQLAlchemy storage to db_path."""
    global DB_PATH, SYSTEM_KEYS_FILE, _engine, _SessionLocal

    with _db_lock:
        if _engine is not None:
            _engine.dispose()
            _engine = None
        DB_PATH = db_path or os.environ.get('IP_DATA_DIR') or _DEFAULT_DATA_DIR
        os.makedirs(DB_PATH, exist_ok=True)
        SYSTEM_KEYS_FILE = os.path.join(DB_PATH, 'system_keys.json')
        db_file = os.path.join(DB_PATH, 'ip_system.db')
        _engine = create_engine(
            f'sqlite:///{db_file}',
            connect_args={'check_same_thread': False},
            future=True,
        )
        event.listen(_engine, 'connect', _enable_sqlite_pragmas)
        Base.metadata.create_all(_engine)
        _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, future=True)


def close_db():
    """Dispose the active SQLAlchemy engine."""
    global _engine, _SessionLocal
    with _db_lock:
        if _engine is not None:
            _engine.dispose()
            _engine = None
            _SessionLocal = None


@contextmanager
def _session_scope():
    with _db_lock:
        session = _SessionLocal()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


configure_db(DB_PATH)


def get_system_keys():
    with _db_lock:
        if os.path.exists(SYSTEM_KEYS_FILE):
            with open(SYSTEM_KEYS_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        private_key, public_key = generate_ecc_keypair()
        encrypted_private_key = encrypt_private_key(private_key, get_system_key_password())
        keys = {
            'private_key': encrypted_private_key,
            'public_key': public_key,
            'encrypted': True,
        }
        with open(SYSTEM_KEYS_FILE, 'w', encoding='utf-8') as f:
            json.dump(keys, f)
        return keys


def create_user(username, password_hash, email, full_name, role, organization, phone, address, password=None):
    private_key, public_key = generate_ecc_keypair()
    encrypted_private_key = encrypt_private_key(private_key, get_system_key_password())
    with _session_scope() as s:
        user = UserModel(
            username=username,
            password_hash=password_hash,
            email=email,
            full_name=full_name,
            role=role,
            organization=organization,
            phone=phone,
            address=address,
            private_key=encrypted_private_key,
            public_key=public_key,
            key_encrypted=True,
            key_version=1,
            created_at=datetime.now().isoformat(),
            is_active=True,
        )
        s.add(user)
        s.flush()
        return _to_record(user)


def get_user_by_username(username):
    if not username:
        return None
    with _session_scope() as s:
        user = s.query(UserModel).filter_by(username=username).first()
        return _to_record(user)


def get_user_by_id(doc_id):
    with _session_scope() as s:
        user = s.get(UserModel, doc_id)
        return _to_record(user)


def update_user(username, updates):
    with _session_scope() as s:
        user = s.query(UserModel).filter_by(username=username).first()
        if not user:
            return
        for key, value in updates.items():
            if hasattr(user, key):
                setattr(user, key, value)


def rotate_user_keys(username):
    """Archive the user's current public key and generate a fresh encrypted ECC keypair."""
    with _session_scope() as s:
        user = s.query(UserModel).filter_by(username=username).first()
        if not user:
            return None
        s.add(UserKeyHistoryModel(
            username=username,
            public_key=user.public_key,
            key_version=user.key_version,
            rotated_at=datetime.now().isoformat(),
        ))
        private_key, public_key = generate_ecc_keypair()
        user.private_key = encrypt_private_key(private_key, get_system_key_password())
        user.public_key = public_key
        user.key_encrypted = True
        user.key_version = (user.key_version or 1) + 1
        s.flush()
        return _to_record(user)


def get_user_public_keys(username):
    """Return active and archived public keys for signature verification."""
    if not username:
        return []
    with _session_scope() as s:
        keys = []
        user = s.query(UserModel).filter_by(username=username).first()
        if user:
            keys.append(user.public_key)
        history = (
            s.query(UserKeyHistoryModel)
            .filter_by(username=username)
            .order_by(UserKeyHistoryModel.id.desc())
            .all()
        )
        keys.extend(h.public_key for h in history)
        return keys


def get_users_by_role(role):
    with _session_scope() as s:
        return _to_records(s.query(UserModel).filter_by(role=role).all())


def get_all_active_users():
    with _session_scope() as s:
        return _to_records(s.query(UserModel).filter_by(is_active=True).order_by(UserModel.username.asc()).all())


def create_ip_document(title, description, creator_username, document_type, keywords):
    now = datetime.now().isoformat()
    with _session_scope() as s:
        doc = IPDocumentModel(
            title=title,
            description=description,
            creator_username=creator_username,
            document_type=document_type,
            keywords=keywords,
            status='draft',
            version=1,
            created_at=now,
            updated_at=now,
        )
        s.add(doc)
        s.flush()
        rec = _to_record(doc)
        return rec.doc_id, rec


def get_ip_documents_by_creator(creator_username):
    with _session_scope() as s:
        return _to_records(s.query(IPDocumentModel).filter_by(creator_username=creator_username).all())


def get_ip_documents_by_status(status):
    with _session_scope() as s:
        return _to_records(s.query(IPDocumentModel).filter_by(status=status).all())


def get_ip_documents_by_registrar(registrar_username):
    with _session_scope() as s:
        return _to_records(s.query(IPDocumentModel).filter_by(registrar_username=registrar_username).all())


def get_ip_documents_by_owner(owner_username):
    with _session_scope() as s:
        return _to_records(s.query(IPDocumentModel).filter_by(owner_username=owner_username).all())


def get_ip_document_by_id(doc_id):
    with _session_scope() as s:
        return _to_record(s.get(IPDocumentModel, doc_id))


def get_ip_document_by_registration_number(reg_number):
    if not reg_number:
        return None
    with _session_scope() as s:
        doc = s.query(IPDocumentModel).filter_by(registration_number=reg_number.strip()).first()
        return _to_record(doc)


def update_ip_document(doc_id, updates):
    with _session_scope() as s:
        doc = s.get(IPDocumentModel, doc_id)
        if not doc:
            return
        updates = dict(updates)
        updates['updated_at'] = datetime.now().isoformat()
        for key, value in updates.items():
            if hasattr(doc, key):
                setattr(doc, key, value)


def get_all_ip_documents():
    with _session_scope() as s:
        return _to_records(s.query(IPDocumentModel).order_by(IPDocumentModel.id.desc()).all())


def search_ip_documents(query_text='', status='', document_type='', creator_username=None, owner_username=None):
    with _session_scope() as s:
        q = s.query(IPDocumentModel)
        if creator_username is not None:
            q = q.filter(IPDocumentModel.creator_username == creator_username)
        if owner_username is not None:
            q = q.filter(IPDocumentModel.owner_username == owner_username)
        if status:
            q = q.filter(IPDocumentModel.status == status)
        if document_type:
            q = q.filter(IPDocumentModel.document_type == document_type)
        if query_text:
            like = f'%{query_text.strip()}%'
            q = q.filter(
                or_(
                    IPDocumentModel.title.ilike(like),
                    IPDocumentModel.description.ilike(like),
                    IPDocumentModel.keywords.ilike(like),
                    IPDocumentModel.registration_number.ilike(like),
                    IPDocumentModel.creator_username.ilike(like),
                )
            )
        return _to_records(q.order_by(IPDocumentModel.id.desc()).all())


def create_file_record(
    original_filename,
    encrypted_filename,
    ip_document_id,
    uploader_username,
    file_size,
    file_hash=None,
    uploader_signature=None,
):
    with _session_scope() as s:
        file_rec = FileRecordModel(
            original_filename=original_filename,
            encrypted_filename=encrypted_filename,
            ip_document_id=ip_document_id,
            uploader_username=uploader_username,
            file_size=file_size,
            file_hash=file_hash,
            uploader_signature=uploader_signature,
            uploaded_at=datetime.now().isoformat(),
            is_encrypted=True,
        )
        s.add(file_rec)
        s.flush()
        rec = _to_record(file_rec)
        return rec.doc_id, rec


def get_files_by_document(ip_document_id):
    with _session_scope() as s:
        return _to_records(s.query(FileRecordModel).filter_by(ip_document_id=ip_document_id).all())


def get_files_by_hash(file_hash):
    if not file_hash:
        return []
    with _session_scope() as s:
        return _to_records(s.query(FileRecordModel).filter_by(file_hash=file_hash).all())


def get_file_by_id(file_id):
    with _session_scope() as s:
        return _to_record(s.get(FileRecordModel, file_id))


def create_shared_secret(from_username, to_username, secret_data, description):
    with _session_scope() as s:
        secret = SharedSecretModel(
            from_username=from_username,
            to_username=to_username,
            secret_data=secret_data,
            description=description,
            created_at=datetime.now().isoformat(),
            is_read=False,
        )
        s.add(secret)
        s.flush()
        rec = _to_record(secret)
        return rec.doc_id, rec


def get_secret_by_id(secret_id):
    with _session_scope() as s:
        return _to_record(s.get(SharedSecretModel, secret_id))


def get_shared_secrets_for_user(username):
    with _session_scope() as s:
        return _to_records(s.query(SharedSecretModel).filter_by(to_username=username).order_by(SharedSecretModel.id.desc()).all())


def get_shared_secrets_by_user(username):
    with _session_scope() as s:
        return _to_records(s.query(SharedSecretModel).filter_by(from_username=username).order_by(SharedSecretModel.id.desc()).all())


def mark_secret_as_read(secret_id):
    with _session_scope() as s:
        secret = s.get(SharedSecretModel, secret_id)
        if secret:
            secret.is_read = True


def create_message(from_username, to_username, subject, content, related_document_id=None):
    with _session_scope() as s:
        msg = MessageModel(
            from_username=from_username,
            to_username=to_username,
            subject=subject,
            content=content,
            related_document_id=related_document_id,
            created_at=datetime.now().isoformat(),
            is_read=False,
        )
        s.add(msg)
        s.flush()
        rec = _to_record(msg)
        return rec.doc_id, rec


def get_message_by_id(msg_id):
    with _session_scope() as s:
        return _to_record(s.get(MessageModel, msg_id))


def get_messages_for_user(username):
    with _session_scope() as s:
        return _to_records(s.query(MessageModel).filter_by(to_username=username).order_by(MessageModel.id.desc()).all())


def get_messages_by_user(username):
    with _session_scope() as s:
        return _to_records(s.query(MessageModel).filter_by(from_username=username).order_by(MessageModel.id.desc()).all())


def mark_message_as_read(msg_id):
    with _session_scope() as s:
        msg = s.get(MessageModel, msg_id)
        if msg:
            msg.is_read = True


def _compute_ownership_entry_hash(prev_hash, ip_document_id, owner_username, previous_owner, transfer_reason, transferred_at):
    canonical = f"{prev_hash}|{ip_document_id}|{owner_username}|{previous_owner or ''}|{transfer_reason or ''}|{transferred_at}"
    return hash_data_sha256(canonical)


def create_ownership_record(
    ip_document_id,
    owner_username,
    previous_owner=None,
    transfer_reason=None,
    signature=None,
    signed_by=None,
    payload=None,
    cosignature=None,
    cosigned_by=None,
):
    now = datetime.now().isoformat()
    with _session_scope() as s:
        last = s.query(OwnershipRecordModel).order_by(OwnershipRecordModel.id.desc()).first()
        prev_hash = last.entry_hash if last else 'GENESIS'
        entry_hash = _compute_ownership_entry_hash(
            prev_hash, ip_document_id, owner_username, previous_owner, transfer_reason, now
        )
        record = OwnershipRecordModel(
            ip_document_id=ip_document_id,
            owner_username=owner_username,
            previous_owner=previous_owner,
            transfer_reason=transfer_reason,
            signature=signature,
            signed_by=signed_by,
            payload=payload,
            cosignature=cosignature,
            cosigned_by=cosigned_by,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            transferred_at=now,
        )
        s.add(record)
        s.flush()
        rec = _to_record(record)
        return rec.doc_id, rec


def get_ownership_history(ip_document_id):
    with _session_scope() as s:
        return _to_records(
            s.query(OwnershipRecordModel)
            .filter_by(ip_document_id=ip_document_id)
            .order_by(OwnershipRecordModel.id.asc())
            .all()
        )


def create_transfer_request(ip_document_id, from_username, to_username, reason, initiator_signature, initiator_payload):
    with _session_scope() as s:
        req = TransferRequestModel(
            ip_document_id=ip_document_id,
            from_username=from_username,
            to_username=to_username,
            reason=reason,
            initiator_signature=initiator_signature,
            initiator_payload=initiator_payload,
            status='pending',
            created_at=datetime.now().isoformat(),
        )
        s.add(req)
        s.flush()
        rec = _to_record(req)
        return rec.doc_id, rec


def get_transfer_request_by_id(transfer_id):
    with _session_scope() as s:
        return _to_record(s.get(TransferRequestModel, transfer_id))


def get_pending_transfers_for_user(username):
    with _session_scope() as s:
        return _to_records(
            s.query(TransferRequestModel)
            .filter_by(to_username=username, status='pending')
            .order_by(TransferRequestModel.id.desc())
            .all()
        )


def get_pending_transfers_by_document(ip_document_id):
    with _session_scope() as s:
        return _to_records(
            s.query(TransferRequestModel)
            .filter_by(ip_document_id=ip_document_id, status='pending')
            .all()
        )


def resolve_transfer_request(transfer_id, new_status):
    with _session_scope() as s:
        req = s.get(TransferRequestModel, transfer_id)
        if req:
            req.status = new_status
            req.resolved_at = datetime.now().isoformat()


def _compute_audit_entry_hash(prev_hash, username, action, details, ip_document_id, timestamp):
    canonical = f"{prev_hash}|{username}|{action}|{details}|{ip_document_id if ip_document_id is not None else ''}|{timestamp}"
    return hash_data_sha256(canonical)


def log_activity(username, action, details, ip_document_id=None):
    now = datetime.now().isoformat()
    with _session_scope() as s:
        last = s.query(ActivityLogModel).order_by(ActivityLogModel.id.desc()).first()
        prev_hash = last.entry_hash if last else 'GENESIS'
        entry_hash = _compute_audit_entry_hash(prev_hash, username, action, details, ip_document_id, now)
        log = ActivityLogModel(
            username=username,
            action=action,
            details=details,
            ip_document_id=ip_document_id,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            timestamp=now,
        )
        s.add(log)


def verify_audit_chain():
    """Verify hash-chain integrity across all activity_log entries."""
    with _session_scope() as s:
        rows = s.query(ActivityLogModel).order_by(ActivityLogModel.id.asc()).all()
        expected_prev = 'GENESIS'
        for row in rows:
            if row.prev_hash != expected_prev:
                return {'valid': False, 'count': len(rows), 'broken_at_id': row.id}
            computed = _compute_audit_entry_hash(
                row.prev_hash, row.username, row.action, row.details, row.ip_document_id, row.timestamp
            )
            if row.entry_hash != computed:
                return {'valid': False, 'count': len(rows), 'broken_at_id': row.id}
            expected_prev = row.entry_hash
        return {'valid': True, 'count': len(rows), 'broken_at_id': None}


def verify_ownership_chain():
    """Verify hash-chain integrity across all ownership ledger entries."""
    with _session_scope() as s:
        rows = s.query(OwnershipRecordModel).order_by(OwnershipRecordModel.id.asc()).all()
        expected_prev = 'GENESIS'
        for row in rows:
            if row.prev_hash != expected_prev:
                return {'valid': False, 'count': len(rows), 'broken_at_id': row.id}
            computed = _compute_ownership_entry_hash(
                row.prev_hash,
                row.ip_document_id,
                row.owner_username,
                row.previous_owner,
                row.transfer_reason,
                row.transferred_at,
            )
            if row.entry_hash != computed:
                return {'valid': False, 'count': len(rows), 'broken_at_id': row.id}
            expected_prev = row.entry_hash
        return {'valid': True, 'count': len(rows), 'broken_at_id': None}


def tamper_activity_log_for_test(log_id, new_action):
    """Test helper simulating direct database tampering on an activity_log row."""
    with _session_scope() as s:
        row = s.get(ActivityLogModel, log_id)
        if row:
            row.action = new_action


def get_activity_log_for_user(username):
    with _session_scope() as s:
        return _to_records(s.query(ActivityLogModel).filter_by(username=username).order_by(ActivityLogModel.id.desc()).all())


def get_activity_log_for_document(ip_document_id):
    with _session_scope() as s:
        return _to_records(
            s.query(ActivityLogModel)
            .filter_by(ip_document_id=ip_document_id)
            .order_by(ActivityLogModel.id.asc())
            .all()
        )


def get_decrypted_system_key():
    keys = get_system_keys()
    if keys.get('encrypted', False):
        return decrypt_private_key(keys['private_key'], get_system_key_password())
    return keys['private_key']


def get_user_private_key(username):
    user = get_user_by_username(username)
    if not user:
        return None
    if user.get('key_encrypted', False):
        return decrypt_private_key(user['private_key'], get_system_key_password())
    return user['private_key']
