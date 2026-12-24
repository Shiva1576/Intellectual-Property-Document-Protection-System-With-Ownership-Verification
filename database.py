import json
import os
import secrets
import threading
from datetime import datetime
from tinydb import TinyDB, Query
from crypto_utils import generate_ecc_keypair, encrypt_private_key, decrypt_private_key

_db_lock = threading.RLock()

DB_PATH = os.environ.get('IP_DATA_DIR', 'data')
db = None
users_table = None
ip_documents_table = None
files_table = None
shared_secrets_table = None
messages_table = None
ownership_table = None
activity_log_table = None
SYSTEM_KEYS_FILE = None

User = Query()
IPDocument = Query()
File = Query()
SharedSecret = Query()
Message = Query()
Ownership = Query()
ActivityLog = Query()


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


def configure_db(db_path=None):
    """Initialize or rebind TinyDB storage and table handles to db_path."""
    global DB_PATH, db, users_table, ip_documents_table, files_table
    global shared_secrets_table, messages_table, ownership_table, activity_log_table
    global SYSTEM_KEYS_FILE

    with _db_lock:
        if db is not None:
            db.close()
        DB_PATH = db_path or os.environ.get('IP_DATA_DIR', 'data')
        os.makedirs(DB_PATH, exist_ok=True)
        SYSTEM_KEYS_FILE = os.path.join(DB_PATH, 'system_keys.json')
        db = TinyDB(os.path.join(DB_PATH, 'ip_system.json'))
        users_table = db.table('users')
        ip_documents_table = db.table('ip_documents')
        files_table = db.table('files')
        shared_secrets_table = db.table('shared_secrets')
        messages_table = db.table('messages')
        ownership_table = db.table('ownership')
        activity_log_table = db.table('activity_log')


def close_db():
    """Close the active TinyDB handle."""
    global db
    with _db_lock:
        if db is not None:
            db.close()
            db = None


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
    with _db_lock:
        private_key, public_key = generate_ecc_keypair()
        encrypted_private_key = encrypt_private_key(private_key, get_system_key_password())
        user_data = {
            'username': username,
            'password_hash': password_hash,
            'email': email,
            'full_name': full_name,
            'role': role,
            'organization': organization,
            'phone': phone,
            'address': address,
            'private_key': encrypted_private_key,
            'public_key': public_key,
            'key_encrypted': True,
            'created_at': datetime.now().isoformat(),
            'is_active': True,
        }
        users_table.insert(user_data)
        return user_data


def get_user_by_username(username):
    with _db_lock:
        result = users_table.search(User.username == username)
        return result[0] if result else None


def get_user_by_id(doc_id):
    with _db_lock:
        return users_table.get(doc_id=doc_id)


def update_user(username, updates):
    with _db_lock:
        users_table.update(updates, User.username == username)


def get_users_by_role(role):
    with _db_lock:
        return users_table.search(User.role == role)


def create_ip_document(title, description, creator_username, document_type, keywords):
    with _db_lock:
        doc_data = {
            'title': title,
            'description': description,
            'creator_username': creator_username,
            'document_type': document_type,
            'keywords': keywords,
            'status': 'draft',
            'created_at': datetime.now().isoformat(),
            'updated_at': datetime.now().isoformat(),
            'registrar_username': None,
            'owner_username': None,
            'registration_number': None,
        }
        doc_id = ip_documents_table.insert(doc_data)
        return doc_id, doc_data


def get_ip_documents_by_creator(creator_username):
    with _db_lock:
        return ip_documents_table.search(IPDocument.creator_username == creator_username)


def get_ip_documents_by_status(status):
    with _db_lock:
        return ip_documents_table.search(IPDocument.status == status)


def get_ip_documents_by_registrar(registrar_username):
    with _db_lock:
        return ip_documents_table.search(IPDocument.registrar_username == registrar_username)


def get_ip_documents_by_owner(owner_username):
    with _db_lock:
        return ip_documents_table.search(IPDocument.owner_username == owner_username)


def get_ip_document_by_id(doc_id):
    with _db_lock:
        return ip_documents_table.get(doc_id=doc_id)


def update_ip_document(doc_id, updates):
    with _db_lock:
        updates['updated_at'] = datetime.now().isoformat()
        ip_documents_table.update(updates, doc_ids=[doc_id])


def create_file_record(
    original_filename,
    encrypted_filename,
    ip_document_id,
    uploader_username,
    file_size,
    file_hash=None,
    uploader_signature=None,
):
    with _db_lock:
        file_data = {
            'original_filename': original_filename,
            'encrypted_filename': encrypted_filename,
            'ip_document_id': ip_document_id,
            'uploader_username': uploader_username,
            'file_size': file_size,
            'file_hash': file_hash,
            'uploader_signature': uploader_signature,
            'uploaded_at': datetime.now().isoformat(),
            'is_encrypted': True,
        }
        file_id = files_table.insert(file_data)
        return file_id, file_data


def get_files_by_document(ip_document_id):
    with _db_lock:
        return files_table.search(File.ip_document_id == ip_document_id)


def get_file_by_id(file_id):
    with _db_lock:
        return files_table.get(doc_id=file_id)


def create_shared_secret(from_username, to_username, secret_data, description):
    with _db_lock:
        secret = {
            'from_username': from_username,
            'to_username': to_username,
            'secret_data': secret_data,
            'description': description,
            'created_at': datetime.now().isoformat(),
            'is_read': False,
        }
        secret_id = shared_secrets_table.insert(secret)
        return secret_id, secret


def get_secret_by_id(secret_id):
    with _db_lock:
        return shared_secrets_table.get(doc_id=secret_id)


def get_shared_secrets_for_user(username):
    with _db_lock:
        return shared_secrets_table.search(SharedSecret.to_username == username)


def get_shared_secrets_by_user(username):
    with _db_lock:
        return shared_secrets_table.search(SharedSecret.from_username == username)


def mark_secret_as_read(secret_id):
    with _db_lock:
        shared_secrets_table.update({'is_read': True}, doc_ids=[secret_id])


def create_message(from_username, to_username, subject, content, related_document_id=None):
    with _db_lock:
        message = {
            'from_username': from_username,
            'to_username': to_username,
            'subject': subject,
            'content': content,
            'related_document_id': related_document_id,
            'created_at': datetime.now().isoformat(),
            'is_read': False,
        }
        msg_id = messages_table.insert(message)
        return msg_id, message


def get_message_by_id(msg_id):
    with _db_lock:
        return messages_table.get(doc_id=msg_id)


def get_messages_for_user(username):
    with _db_lock:
        return messages_table.search(Message.to_username == username)


def get_messages_by_user(username):
    with _db_lock:
        return messages_table.search(Message.from_username == username)


def mark_message_as_read(msg_id):
    with _db_lock:
        messages_table.update({'is_read': True}, doc_ids=[msg_id])


def create_ownership_record(
    ip_document_id,
    owner_username,
    previous_owner=None,
    transfer_reason=None,
    signature=None,
    signed_by=None,
    payload=None,
):
    with _db_lock:
        record = {
            'ip_document_id': ip_document_id,
            'owner_username': owner_username,
            'previous_owner': previous_owner,
            'transfer_reason': transfer_reason,
            'signature': signature,
            'signed_by': signed_by,
            'payload': payload,
            'transferred_at': datetime.now().isoformat(),
        }
        record_id = ownership_table.insert(record)
        return record_id, record


def get_ownership_history(ip_document_id):
    with _db_lock:
        return ownership_table.search(Ownership.ip_document_id == ip_document_id)


def log_activity(username, action, details, ip_document_id=None):
    with _db_lock:
        log = {
            'username': username,
            'action': action,
            'details': details,
            'ip_document_id': ip_document_id,
            'timestamp': datetime.now().isoformat(),
        }
        activity_log_table.insert(log)


def get_activity_log_for_user(username):
    with _db_lock:
        return activity_log_table.search(ActivityLog.username == username)


def get_activity_log_for_document(ip_document_id):
    with _db_lock:
        return activity_log_table.search(ActivityLog.ip_document_id == ip_document_id)


def get_all_ip_documents():
    with _db_lock:
        return ip_documents_table.all()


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
