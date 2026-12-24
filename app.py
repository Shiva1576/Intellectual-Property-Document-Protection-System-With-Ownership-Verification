from datetime import datetime
from functools import wraps
import io
import os

from flask import Flask, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from crypto_utils import (
    decrypt_file,
    encrypt_file,
    hash_data_sha256,
    sign_data,
    verify_signature,
)
from database import (
    create_file_record,
    create_ip_document,
    create_message,
    create_ownership_record,
    create_shared_secret,
    create_user,
    get_activity_log_for_document,
    get_all_ip_documents,
    get_decrypted_system_key,
    get_file_by_id,
    get_files_by_document,
    get_ip_document_by_id,
    get_ip_documents_by_creator,
    get_ip_documents_by_owner,
    get_ip_documents_by_registrar,
    get_ip_documents_by_status,
    get_message_by_id,
    get_messages_by_user,
    get_messages_for_user,
    get_ownership_history,
    get_secret_by_id,
    get_session_secret,
    get_shared_secrets_for_user,
    get_system_keys,
    get_user_by_username,
    get_user_private_key,
    get_users_by_role,
    log_activity,
    mark_message_as_read,
    mark_secret_as_read,
    update_ip_document,
    update_user,
)

app = Flask(__name__)
app.secret_key = get_session_secret()
app.config['UPLOAD_FOLDER'] = 'static/uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
csrf = CSRFProtect(app)

ALLOWED_EXTENSIONS = {'pdf', 'doc', 'docx', 'txt', 'png', 'jpg', 'jpeg', 'zip'}
ALLOWED_ROLES = {'ip_generator', 'patent_registrar', 'patent_owner'}


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            flash('Please login to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'username' not in session:
                flash('Please login to access this page.', 'warning')
                return redirect(url_for('login'))
            if session.get('role') != role:
                flash('You do not have permission to access this page.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def _verify_document_chain(document, ownership_history, files):
    """Verify ECDSA signatures for registrar approval, ownership history, and files."""
    approval_status = 'unsigned'
    if document.get('status') == 'approved':
        sig = document.get('approval_signature')
        payload = document.get('approval_payload')
        registrar_name = document.get('registrar_username')
        registrar_user = get_user_by_username(registrar_name) if registrar_name else None
        if sig and payload and registrar_user:
            approval_status = (
                'valid'
                if verify_signature(payload, sig, registrar_user['public_key'])
                else 'invalid'
            )
        elif sig or payload:
            approval_status = 'invalid'

    ownership_checks = []
    for record in ownership_history:
        sig = record.get('signature')
        payload = record.get('payload')
        signer_name = record.get('signed_by')
        signer = get_user_by_username(signer_name) if signer_name else None
        if sig and payload and signer:
            status = 'valid' if verify_signature(payload, sig, signer['public_key']) else 'invalid'
        elif sig or payload:
            status = 'invalid'
        else:
            status = 'unsigned'
        ownership_checks.append(status)

    file_checks = []
    for file_rec in files:
        sig = file_rec.get('uploader_signature')
        file_hash = file_rec.get('file_hash')
        uploader = get_user_by_username(file_rec.get('uploader_username'))
        if sig and file_hash and uploader:
            status = 'valid' if verify_signature(file_hash, sig, uploader['public_key']) else 'invalid'
        elif sig or file_hash:
            status = 'invalid'
        else:
            status = 'unsigned'
        file_checks.append(status)

    has_signatures = (
        approval_status == 'valid'
        or any(s == 'valid' for s in ownership_checks)
        or any(s == 'valid' for s in file_checks)
    )
    all_present_valid = (
        approval_status != 'invalid'
        and all(s != 'invalid' for s in ownership_checks)
        and all(s != 'invalid' for s in file_checks)
        and (document.get('status') != 'approved' or approval_status == 'valid')
        and all(s == 'valid' for s in ownership_checks)
        and all(s == 'valid' for s in file_checks)
    )
    return {
        'approval_status': approval_status,
        'ownership_checks': ownership_checks,
        'file_checks': file_checks,
        'cryptographically_verified': bool(has_signatures and all_present_valid),
    }


@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''
        confirm_password = request.form.get('confirm_password') or ''
        email = (request.form.get('email') or '').strip()
        full_name = (request.form.get('full_name') or '').strip()
        role = (request.form.get('role') or '').strip()
        organization = (request.form.get('organization') or '').strip()
        phone = (request.form.get('phone') or '').strip()
        address = (request.form.get('address') or '').strip()

        if not all([username, password, email, full_name, role]):
            flash('Please fill in all required fields.', 'danger')
            return render_template('signup.html')

        if role not in ALLOWED_ROLES:
            flash('Invalid role selected.', 'danger')
            return render_template('signup.html')

        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('signup.html')

        if get_user_by_username(username):
            flash('Username already exists.', 'danger')
            return render_template('signup.html')

        password_hash = generate_password_hash(password)
        create_user(username, password_hash, email, full_name, role, organization, phone, address)

        log_activity(username, 'signup', f'New {role} account created')
        flash('Account created successfully! Please login.', 'success')
        return redirect(url_for('login'))

    return render_template('signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''

        user = get_user_by_username(username)

        if user and check_password_hash(user['password_hash'], password):
            session['username'] = user['username']
            session['role'] = user['role']
            session['full_name'] = user['full_name']
            log_activity(username, 'login', 'User logged in')
            flash(f'Welcome back, {user["full_name"]}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'danger')

    return render_template('login.html')


@app.route('/logout')
def logout():
    if 'username' in session:
        log_activity(session['username'], 'logout', 'User logged out')
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))


@app.route('/dashboard')
@login_required
def dashboard():
    role = session.get('role')
    if role == 'ip_generator':
        return redirect(url_for('ip_generator_dashboard'))
    elif role == 'patent_registrar':
        return redirect(url_for('registrar_dashboard'))
    elif role == 'patent_owner':
        return redirect(url_for('owner_dashboard'))
    session.clear()
    flash('Invalid session role. Please login again.', 'warning')
    return redirect(url_for('login'))


@app.route('/ip-generator')
@role_required('ip_generator')
def ip_generator_dashboard():
    documents = get_ip_documents_by_creator(session['username'])
    return render_template('ip_generator/dashboard.html', documents=documents)


@app.route('/ip-generator/create', methods=['GET', 'POST'])
@role_required('ip_generator')
def ip_create_document():
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        description = (request.form.get('description') or '').strip()
        document_type = (request.form.get('document_type') or '').strip()
        keywords = (request.form.get('keywords') or '').strip()

        if not all([title, description, document_type]):
            flash('Please fill in all required document fields.', 'danger')
            return render_template('ip_generator/create_document.html')

        doc_id, _ = create_ip_document(
            title, description, session['username'], document_type, keywords
        )
        log_activity(session['username'], 'create_document', f'Created IP document: {title}', doc_id)
        flash('IP Document created successfully!', 'success')
        return redirect(url_for('ip_generator_dashboard'))

    return render_template('ip_generator/create_document.html')


@app.route('/ip-generator/upload/<int:doc_id>', methods=['GET', 'POST'])
@role_required('ip_generator')
def ip_upload_files(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document or document['creator_username'] != session['username']:
        flash('Document not found or access denied.', 'danger')
        return redirect(url_for('ip_generator_dashboard'))

    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected.', 'danger')
            return redirect(request.url)

        file = request.files['file']
        if file.filename == '':
            flash('No file selected.', 'danger')
            return redirect(request.url)

        if not allowed_file(file.filename):
            flash('File type is not allowed.', 'danger')
            return redirect(request.url)

        filename = secure_filename(file.filename)
        if not filename:
            flash('Invalid filename.', 'danger')
            return redirect(request.url)

        file_data = file.read()
        user_private_key = get_user_private_key(session['username'])
        system_keys = get_system_keys()

        encrypted_data = encrypt_file(file_data, user_private_key, system_keys['public_key'])
        file_hash = hash_data_sha256(file_data)
        uploader_signature = sign_data(file_hash, user_private_key)

        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        encrypted_filename = f"enc_{datetime.now().strftime('%Y%m%d%H%M%S%f')}_{filename}"
        encrypted_path = os.path.join(app.config['UPLOAD_FOLDER'], encrypted_filename)

        with open(encrypted_path, 'w', encoding='utf-8') as f:
            f.write(encrypted_data)

        create_file_record(
            filename,
            encrypted_filename,
            doc_id,
            session['username'],
            len(file_data),
            file_hash=file_hash,
            uploader_signature=uploader_signature,
        )
        log_activity(session['username'], 'upload_file', f'Uploaded encrypted file: {filename}', doc_id)

        flash('File uploaded and encrypted successfully!', 'success')
        return redirect(url_for('ip_view_submissions'))

    files = get_files_by_document(doc_id)
    return render_template('ip_generator/upload_files.html', document=document, files=files, doc_id=doc_id)


@app.route('/ip-generator/share/<int:doc_id>', methods=['GET', 'POST'])
@role_required('ip_generator')
def ip_share_with_registrar(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document or document['creator_username'] != session['username']:
        flash('Document not found or access denied.', 'danger')
        return redirect(url_for('ip_generator_dashboard'))

    registrars = get_users_by_role('patent_registrar')

    if request.method == 'POST':
        registrar_username = (request.form.get('registrar') or '').strip()
        secret_info = request.form.get('secret_info') or ''
        message_content = (request.form.get('message') or '').strip()

        registrar = get_user_by_username(registrar_username)
        if not registrar or registrar.get('role') != 'patent_registrar':
            flash('Selected registrar not found.', 'danger')
            return redirect(url_for('ip_share_with_registrar', doc_id=doc_id))

        update_ip_document(doc_id, {'status': 'submitted', 'registrar_username': registrar_username})

        if secret_info:
            user_private_key = get_user_private_key(session['username'])
            encrypted_secret = encrypt_file(
                secret_info.encode('utf-8'), user_private_key, registrar['public_key']
            )
            create_shared_secret(
                session['username'],
                registrar_username,
                encrypted_secret,
                f'Secret for document: {document["title"]}',
            )

        if message_content:
            create_message(
                session['username'],
                registrar_username,
                f'IP Document Submission: {document["title"]}',
                message_content,
                doc_id,
            )

        log_activity(session['username'], 'share_document', f'Shared document with registrar: {registrar_username}', doc_id)
        flash('Document shared with registrar successfully!', 'success')
        return redirect(url_for('ip_generator_dashboard'))

    return render_template('ip_generator/share_registrar.html', document=document, registrars=registrars, doc_id=doc_id)


@app.route('/ip-generator/submissions')
@role_required('ip_generator')
def ip_view_submissions():
    documents = get_ip_documents_by_creator(session['username'])
    documents_with_files = []
    for doc in documents:
        doc_copy = dict(doc)
        doc_copy['files'] = get_files_by_document(doc.doc_id)
        doc_copy['doc_id'] = doc.doc_id
        documents_with_files.append(doc_copy)
    return render_template('ip_generator/view_submissions.html', documents=documents_with_files)


@app.route('/ip-generator/profile', methods=['GET', 'POST'])
@role_required('ip_generator')
def ip_manage_profile():
    user = get_user_by_username(session['username'])

    if request.method == 'POST':
        updates = {
            'email': (request.form.get('email') or '').strip(),
            'full_name': (request.form.get('full_name') or '').strip(),
            'organization': (request.form.get('organization') or '').strip(),
            'phone': (request.form.get('phone') or '').strip(),
            'address': (request.form.get('address') or '').strip(),
        }
        update_user(session['username'], updates)
        session['full_name'] = updates['full_name']
        log_activity(session['username'], 'update_profile', 'Profile updated')
        flash('Profile updated successfully!', 'success')
        return redirect(url_for('ip_manage_profile'))

    return render_template('ip_generator/manage_profile.html', user=user)


@app.route('/registrar')
@role_required('patent_registrar')
def registrar_dashboard():
    submitted_docs = get_ip_documents_by_status('submitted')
    my_docs = get_ip_documents_by_registrar(session['username'])
    return render_template('registrar/dashboard.html', submitted_docs=submitted_docs, my_docs=my_docs)


@app.route('/registrar/review/<int:doc_id>', methods=['GET', 'POST'])
@role_required('patent_registrar')
def registrar_review(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document:
        flash('Document not found.', 'danger')
        return redirect(url_for('registrar_dashboard'))

    files = get_files_by_document(doc_id)
    creator = get_user_by_username(document['creator_username'])

    if request.method == 'POST':
        action = request.form.get('action')
        comments = (request.form.get('comments') or '').strip()

        if action not in ('approve', 'reject'):
            flash('Invalid review action.', 'danger')
            return redirect(url_for('registrar_review', doc_id=doc_id))

        if action == 'approve':
            reg_number = f"PAT-{datetime.now().strftime('%Y%m%d')}-{doc_id:04d}"
            approval_payload = f"approve:{doc_id}:{reg_number}:{document['creator_username']}:{session['username']}"
            registrar_private_key = get_user_private_key(session['username'])
            approval_signature = sign_data(approval_payload, registrar_private_key)
            update_ip_document(doc_id, {
                'status': 'approved',
                'registrar_username': session['username'],
                'registration_number': reg_number,
                'approval_payload': approval_payload,
                'approval_signature': approval_signature,
            })
            log_activity(session['username'], 'approve_document', f'Approved document with reg number: {reg_number}', doc_id)
            flash(f'Document approved! Registration Number: {reg_number}', 'success')
        else:
            update_ip_document(doc_id, {'status': 'rejected', 'registrar_username': session['username']})
            log_activity(session['username'], 'reject_document', 'Document rejected', doc_id)
            flash('Document rejected.', 'warning')

        if comments:
            create_message(session['username'], document['creator_username'], f'Review Comments: {document["title"]}', comments, doc_id)

        return redirect(url_for('registrar_dashboard'))

    return render_template('registrar/review.html', document=document, files=files, creator=creator, doc_id=doc_id)


@app.route('/registrar/download-encrypted/<int:file_id>')
@role_required('patent_registrar')
def registrar_download_encrypted(file_id):
    file_record = get_file_by_id(file_id)
    if not file_record:
        flash('File not found.', 'danger')
        return redirect(url_for('registrar_dashboard'))

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_record['encrypted_filename'])

    if os.path.exists(file_path):
        log_activity(session['username'], 'download_encrypted', f'Downloaded encrypted file: {file_record["original_filename"]}')
        return send_file(file_path, as_attachment=True, download_name=f"encrypted_{file_record['original_filename']}.enc")

    flash('File not found on server.', 'danger')
    return redirect(url_for('registrar_dashboard'))


@app.route('/registrar/verify/<int:doc_id>')
@role_required('patent_registrar')
def registrar_verify_ownership(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document:
        flash('Document not found.', 'danger')
        return redirect(url_for('registrar_dashboard'))

    ownership_history = get_ownership_history(doc_id)
    files = get_files_by_document(doc_id)
    creator = get_user_by_username(document['creator_username'])
    owner = get_user_by_username(document['owner_username']) if document['owner_username'] else None
    verification = _verify_document_chain(document, ownership_history, files)

    return render_template(
        'registrar/verify_ownership.html',
        document=document,
        ownership_history=ownership_history,
        files=files,
        creator=creator,
        owner=owner,
        verification=verification,
        doc_id=doc_id,
    )


@app.route('/registrar/registry')
@role_required('patent_registrar')
def registrar_manage_registry():
    all_docs = get_all_ip_documents()
    docs_with_info = []
    for doc in all_docs:
        doc_copy = dict(doc)
        doc_copy['doc_id'] = doc.doc_id
        doc_copy['creator'] = get_user_by_username(doc['creator_username'])
        docs_with_info.append(doc_copy)
    return render_template('registrar/manage_registry.html', documents=docs_with_info)


@app.route('/registrar/communications')
@role_required('patent_registrar')
def registrar_communications():
    received_messages = get_messages_for_user(session['username'])
    sent_messages = get_messages_by_user(session['username'])
    secrets = get_shared_secrets_for_user(session['username'])
    return render_template(
        'registrar/communications.html',
        received_messages=received_messages,
        sent_messages=sent_messages,
        secrets=secrets,
    )


@app.route('/owner')
@role_required('patent_owner')
def owner_dashboard():
    owned_docs = get_ip_documents_by_owner(session['username'])
    approved_docs = [d for d in get_ip_documents_by_status('approved') if d.get('owner_username') is None]
    return render_template('owner/dashboard.html', owned_docs=owned_docs, approved_docs=approved_docs)


@app.route('/owner/claim/<int:doc_id>', methods=['POST'])
@role_required('patent_owner')
def owner_claim_patent(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document or document['status'] != 'approved':
        flash('Cannot claim this patent.', 'danger')
        return redirect(url_for('owner_dashboard'))

    if document.get('owner_username') is not None:
        flash('This patent has already been claimed.', 'danger')
        return redirect(url_for('owner_dashboard'))

    owner_private_key = get_user_private_key(session['username'])
    claim_payload = f"claim:{doc_id}:{session['username']}"
    signature = sign_data(claim_payload, owner_private_key)

    update_ip_document(doc_id, {'owner_username': session['username']})
    create_ownership_record(
        doc_id,
        session['username'],
        None,
        'Initial ownership claim',
        signature=signature,
        signed_by=session['username'],
        payload=claim_payload,
    )
    log_activity(session['username'], 'claim_ownership', 'Claimed ownership of patent', doc_id)

    flash('Patent ownership claimed successfully!', 'success')
    return redirect(url_for('owner_dashboard'))


@app.route('/owner/patents')
@role_required('patent_owner')
def owner_view_patents():
    owned_docs = get_ip_documents_by_owner(session['username'])
    docs_with_files = []
    for doc in owned_docs:
        doc_copy = dict(doc)
        doc_copy['files'] = get_files_by_document(doc.doc_id)
        doc_copy['doc_id'] = doc.doc_id
        docs_with_files.append(doc_copy)
    return render_template('owner/view_patents.html', documents=docs_with_files)


@app.route('/owner/download-encrypted/<int:file_id>')
@role_required('patent_owner')
def owner_download_encrypted(file_id):
    file_record = get_file_by_id(file_id)
    if not file_record:
        flash('File not found.', 'danger')
        return redirect(url_for('owner_view_patents'))

    document = get_ip_document_by_id(file_record['ip_document_id'])
    if not document or document.get('owner_username') != session['username']:
        flash('Access denied.', 'danger')
        return redirect(url_for('owner_view_patents'))

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_record['encrypted_filename'])

    if os.path.exists(file_path):
        log_activity(session['username'], 'download_encrypted', f'Downloaded encrypted file: {file_record["original_filename"]}')
        return send_file(file_path, as_attachment=True, download_name=f"encrypted_{file_record['original_filename']}.enc")

    flash('File not found on server.', 'danger')
    return redirect(url_for('owner_view_patents'))


@app.route('/owner/download-decrypted/<int:file_id>')
@role_required('patent_owner')
def owner_download_decrypted(file_id):
    file_record = get_file_by_id(file_id)
    if not file_record:
        flash('File not found.', 'danger')
        return redirect(url_for('owner_view_patents'))

    document = get_ip_document_by_id(file_record['ip_document_id'])
    if not document or document.get('owner_username') != session['username']:
        flash('Access denied.', 'danger')
        return redirect(url_for('owner_view_patents'))

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_record['encrypted_filename'])

    if os.path.exists(file_path):
        with open(file_path, 'r', encoding='utf-8') as f:
            encrypted_data = f.read()

        uploader = get_user_by_username(file_record['uploader_username'])
        if not uploader:
            flash('Uploader record not found.', 'danger')
            return redirect(url_for('owner_view_patents'))

        system_private_key = get_decrypted_system_key()

        try:
            decrypted_data = decrypt_file(encrypted_data, system_private_key, uploader['public_key'])
            expected_hash = file_record.get('file_hash')
            if expected_hash and hash_data_sha256(decrypted_data) != expected_hash:
                flash('File integrity check failed.', 'danger')
                return redirect(url_for('owner_view_patents'))

            log_activity(session['username'], 'download_decrypted', f'Downloaded decrypted file: {file_record["original_filename"]}')

            return send_file(
                io.BytesIO(decrypted_data),
                as_attachment=True,
                download_name=file_record['original_filename'],
            )
        except Exception:
            flash('Error decrypting file.', 'danger')
            return redirect(url_for('owner_view_patents'))

    flash('File not found on server.', 'danger')
    return redirect(url_for('owner_view_patents'))


@app.route('/owner/transfer/<int:doc_id>', methods=['GET', 'POST'])
@role_required('patent_owner')
def owner_transfer_ownership(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document or document['owner_username'] != session['username']:
        flash('Access denied.', 'danger')
        return redirect(url_for('owner_dashboard'))

    other_owners = [u for u in get_users_by_role('patent_owner') if u['username'] != session['username']]

    if request.method == 'POST':
        new_owner = (request.form.get('new_owner') or '').strip()
        reason = (request.form.get('reason') or '').strip()

        target_user = get_user_by_username(new_owner)
        if not target_user or target_user.get('role') != 'patent_owner' or new_owner == session['username']:
            flash('Selected recipient must be another valid Patent Owner.', 'danger')
            return redirect(url_for('owner_transfer_ownership', doc_id=doc_id))

        if not reason:
            flash('Please provide a reason for the transfer.', 'danger')
            return redirect(url_for('owner_transfer_ownership', doc_id=doc_id))

        owner_private_key = get_user_private_key(session['username'])
        transfer_payload = f"transfer:{doc_id}:{session['username']}:{new_owner}:{reason}"
        signature = sign_data(transfer_payload, owner_private_key)

        update_ip_document(doc_id, {'owner_username': new_owner})
        create_ownership_record(
            doc_id,
            new_owner,
            session['username'],
            reason,
            signature=signature,
            signed_by=session['username'],
            payload=transfer_payload,
        )
        log_activity(session['username'], 'transfer_ownership', f'Transferred ownership to {new_owner}', doc_id)

        create_message(
            session['username'],
            new_owner,
            f'Ownership Transfer: {document["title"]}',
            f'Ownership of "{document["title"]}" has been transferred to you. Reason: {reason}',
            doc_id,
        )

        flash('Ownership transferred successfully!', 'success')
        return redirect(url_for('owner_dashboard'))

    return render_template('owner/transfer_ownership.html', document=document, other_owners=other_owners, doc_id=doc_id)


@app.route('/owner/history/<int:doc_id>')
@role_required('patent_owner')
def owner_document_history(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document or document['owner_username'] != session['username']:
        flash('Access denied.', 'danger')
        return redirect(url_for('owner_dashboard'))

    ownership_history = get_ownership_history(doc_id)
    activity_log = get_activity_log_for_document(doc_id)

    return render_template(
        'owner/document_history.html',
        document=document,
        ownership_history=ownership_history,
        activity_log=activity_log,
        doc_id=doc_id,
    )


@app.route('/owner/secrets')
@role_required('patent_owner')
def owner_secrets():
    secrets = get_shared_secrets_for_user(session['username'])
    messages = get_messages_for_user(session['username'])
    return render_template('owner/secrets.html', secrets=secrets, messages=messages)


@app.route('/messages/<int:msg_id>/read', methods=['POST'])
@login_required
def read_message(msg_id):
    msg = get_message_by_id(msg_id)
    if not msg or msg['to_username'] != session['username']:
        flash('Message not found or access denied.', 'danger')
        return redirect(url_for('dashboard'))

    mark_message_as_read(msg_id)
    flash('Message marked as read.', 'info')
    if session.get('role') == 'patent_registrar':
        return redirect(url_for('registrar_communications'))
    if session.get('role') == 'patent_owner':
        return redirect(url_for('owner_secrets'))
    return redirect(url_for('dashboard'))


@app.route('/decrypt-secret/<int:secret_id>')
@login_required
def decrypt_secret(secret_id):
    secret = get_secret_by_id(secret_id)
    if not secret or secret['to_username'] != session['username']:
        return jsonify({'error': 'Access denied'}), 403

    user_private_key = get_user_private_key(session['username'])
    sender = get_user_by_username(secret['from_username'])
    if not user_private_key or not sender:
        return jsonify({'error': 'Decryption failed'}), 500

    try:
        decrypted = decrypt_file(secret['secret_data'], user_private_key, sender['public_key'])
        mark_secret_as_read(secret_id)
        return jsonify({'decrypted': decrypted.decode('utf-8')})
    except Exception:
        return jsonify({'error': 'Decryption failed'}), 500


@app.after_request
def add_header(response):
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response


if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    debug_mode = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(host='0.0.0.0', port=5000, debug=debug_mode)
