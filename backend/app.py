from datetime import datetime
from functools import wraps
import io
import mimetypes
import os
import secrets

from flask import Flask, Response, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

if __package__:
    from .cert_utils import build_certificate_payload, generate_certificate_pdf
    from .crypto_utils import (
        decrypt_file,
        encrypt_file,
        hash_data_sha256,
        sign_data,
        verify_signature,
    )
    from .database import (
        create_file_record,
        create_ip_document,
        create_message,
        create_ownership_record,
        create_shared_secret,
        create_transfer_request,
        create_user,
        get_activity_log_for_document,
        get_all_active_users,
        get_decrypted_system_key,
        get_file_by_id,
        get_files_by_document,
        get_files_by_hash,
        get_ip_document_by_id,
        get_ip_document_by_registration_number,
        get_ip_documents_by_creator,
        get_ip_documents_by_owner,
        get_ip_documents_by_registrar,
        get_ip_documents_by_status,
        get_message_by_id,
        get_messages_by_user,
        get_messages_for_user,
        get_ownership_history,
        get_pending_transfers_by_document,
        get_pending_transfers_for_user,
        get_secret_by_id,
        get_session_secret,
        get_shared_secrets_for_user,
        get_system_keys,
        get_transfer_request_by_id,
        get_user_by_username,
        get_user_private_key,
        get_user_public_keys,
        get_users_by_role,
        log_activity,
        mark_message_as_read,
        mark_secret_as_read,
        resolve_transfer_request,
        rotate_user_keys,
        search_ip_documents,
        update_ip_document,
        update_user,
        verify_audit_chain,
        verify_ownership_chain,
    )
else:
    from cert_utils import build_certificate_payload, generate_certificate_pdf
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
        create_transfer_request,
        create_user,
        get_activity_log_for_document,
        get_all_active_users,
        get_decrypted_system_key,
        get_file_by_id,
        get_files_by_document,
        get_files_by_hash,
        get_ip_document_by_id,
        get_ip_document_by_registration_number,
        get_ip_documents_by_creator,
        get_ip_documents_by_owner,
        get_ip_documents_by_registrar,
        get_ip_documents_by_status,
        get_message_by_id,
        get_messages_by_user,
        get_messages_for_user,
        get_ownership_history,
        get_pending_transfers_by_document,
        get_pending_transfers_for_user,
        get_secret_by_id,
        get_session_secret,
        get_shared_secrets_for_user,
        get_system_keys,
        get_transfer_request_by_id,
        get_user_by_username,
        get_user_private_key,
        get_user_public_keys,
        get_users_by_role,
        log_activity,
        mark_message_as_read,
        mark_secret_as_read,
        resolve_transfer_request,
        rotate_user_keys,
        search_ip_documents,
        update_ip_document,
        update_user,
        verify_audit_chain,
        verify_ownership_chain,
    )

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BACKEND_DIR)
FRONTEND_DIR = os.path.join(ROOT_DIR, 'frontend')

app = Flask(
    __name__,
    template_folder=os.path.join(FRONTEND_DIR, 'templates'),
    static_folder=os.path.join(FRONTEND_DIR, 'static'),
    static_url_path='/static',
)
app.secret_key = get_session_secret()
app.config['UPLOAD_FOLDER'] = os.path.join(BACKEND_DIR, 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
csrf = CSRFProtect(app)

ALLOWED_EXTENSIONS = {'pdf', 'doc', 'docx', 'txt', 'png', 'jpg', 'jpeg', 'zip'}
PREVIEWABLE_EXTENSIONS = {'pdf', 'txt', 'png', 'jpg', 'jpeg'}
ALLOWED_ROLES = {'ip_generator', 'patent_registrar', 'patent_owner'}
DOCUMENT_TYPES = ['Patent', 'Trademark', 'Copyright', 'Trade Secret', 'Industrial Design']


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


def _verify_with_user_keys(payload, signature, username):
    """Verify ECDSA signature against any current or historical public key for username."""
    if not payload or not signature or not username:
        return False
    for pub_key in get_user_public_keys(username):
        if verify_signature(payload, signature, pub_key):
            return True
    return False


def _verify_document_chain(document, ownership_history, files):
    """Verify ECDSA signatures and ledger hash-chains for a document."""
    approval_status = 'unsigned'
    if document.get('status') == 'approved':
        sig = document.get('approval_signature')
        payload = document.get('approval_payload')
        registrar_name = document.get('registrar_username')
        if sig and payload and registrar_name:
            approval_status = 'valid' if _verify_with_user_keys(payload, sig, registrar_name) else 'invalid'
        elif sig or payload:
            approval_status = 'invalid'

    ownership_checks = []
    for record in ownership_history:
        sig = record.get('signature')
        payload = record.get('payload')
        signer_name = record.get('signed_by')
        if sig and payload and signer_name:
            valid_sig = _verify_with_user_keys(payload, sig, signer_name)
            if valid_sig and record.get('cosignature') and record.get('cosigned_by'):
                cosign_payload = (
                    f"accept_transfer:{document.get('id')}:{record.get('previous_owner')}:"
                    f"{record.get('cosigned_by')}:{record.get('transfer_reason')}"
                )
                if not _verify_with_user_keys(cosign_payload, record['cosignature'], record['cosigned_by']):
                    valid_sig = False
            status = 'valid' if valid_sig else 'invalid'
        elif sig or payload:
            status = 'invalid'
        else:
            status = 'unsigned'
        ownership_checks.append(status)

    file_checks = []
    for file_rec in files:
        sig = file_rec.get('uploader_signature')
        file_hash = file_rec.get('file_hash')
        uploader_name = file_rec.get('uploader_username')
        if sig and file_hash and uploader_name:
            status = 'valid' if _verify_with_user_keys(file_hash, sig, uploader_name) else 'invalid'
        elif sig or file_hash:
            status = 'invalid'
        else:
            status = 'unsigned'
        file_checks.append(status)

    audit_chain = verify_audit_chain()
    ownership_chain = verify_ownership_chain()

    has_signatures = (
        approval_status == 'valid'
        or any(s == 'valid' for s in ownership_checks)
        or any(s == 'valid' for s in file_checks)
    )
    all_present_valid = (
        approval_status != 'invalid'
        and all(s == 'valid' for s in ownership_checks)
        and all(s == 'valid' for s in file_checks)
        and (document.get('status') != 'approved' or approval_status == 'valid')
        and audit_chain['valid']
        and ownership_chain['valid']
    )
    return {
        'approval_status': approval_status,
        'ownership_checks': ownership_checks,
        'file_checks': file_checks,
        'audit_chain': audit_chain,
        'ownership_chain': ownership_chain,
        'cryptographically_verified': bool(has_signatures and all_present_valid),
    }


@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


@app.route('/verify', methods=['GET', 'POST'])
def public_verify():
    """Public verification portal by registration number or uploaded file SHA-256 hash."""
    results = []
    searched = False
    reg_number = ''
    computed_hash = None

    if request.method == 'POST':
        searched = True
        reg_number = (request.form.get('registration_number') or '').strip()
        uploaded = request.files.get('file')

        docs = []
        if reg_number:
            doc = get_ip_document_by_registration_number(reg_number)
            if doc:
                docs.append(doc)
        elif uploaded and uploaded.filename:
            computed_hash = hash_data_sha256(uploaded.read())
            matched_files = get_files_by_hash(computed_hash)
            seen_ids = set()
            for mf in matched_files:
                doc_id = mf['ip_document_id']
                if doc_id in seen_ids:
                    continue
                seen_ids.add(doc_id)
                doc = get_ip_document_by_id(doc_id)
                if doc and doc.get('status') == 'approved':
                    docs.append(doc)
        else:
            flash('Enter a registration number or upload a file to verify.', 'warning')
            searched = False

        for doc in docs:
            files = get_files_by_document(doc.doc_id)
            ownership_history = get_ownership_history(doc.doc_id)
            verification = _verify_document_chain(doc, ownership_history, files)
            creator = get_user_by_username(doc['creator_username'])
            owner = get_user_by_username(doc['owner_username']) if doc.get('owner_username') else None
            results.append({
                'document': doc,
                'files': files,
                'ownership_history': ownership_history,
                'verification': verification,
                'creator': creator,
                'owner': owner,
            })

    return render_template(
        'verify.html',
        results=results,
        searched=searched,
        reg_number=reg_number,
        computed_hash=computed_hash,
    )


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


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def manage_profile():
    """Unified profile, password change, and ECC key rotation for all roles."""
    user = get_user_by_username(session['username'])
    if not user:
        session.clear()
        return redirect(url_for('login'))

    if request.method == 'POST':
        action = request.form.get('action') or 'update_profile'

        if action == 'change_password':
            current_pw = request.form.get('current_password') or ''
            new_pw = request.form.get('new_password') or ''
            confirm_pw = request.form.get('confirm_password') or ''
            if not check_password_hash(user['password_hash'], current_pw):
                flash('Current password is incorrect.', 'danger')
            elif not new_pw or new_pw != confirm_pw:
                flash('New passwords must be non-empty and match.', 'danger')
            else:
                update_user(session['username'], {'password_hash': generate_password_hash(new_pw)})
                log_activity(session['username'], 'change_password', 'Updated account password')
                flash('Password changed successfully!', 'success')
            return redirect(url_for('manage_profile'))

        if action == 'rotate_keys':
            rotated = rotate_user_keys(session['username'])
            log_activity(
                session['username'],
                'rotate_keys',
                f'Rotated ECC keypair to version {rotated["key_version"]}',
            )
            flash(f'ECC keypair rotated to version {rotated["key_version"]}. Historical signatures remain verifiable.', 'success')
            return redirect(url_for('manage_profile'))

        updates = {
            'email': (request.form.get('email') or '').strip(),
            'full_name': (request.form.get('full_name') or '').strip(),
            'organization': (request.form.get('organization') or '').strip(),
            'phone': (request.form.get('phone') or '').strip(),
            'address': (request.form.get('address') or '').strip(),
        }
        if not updates['email'] or not updates['full_name']:
            flash('Full name and email are required.', 'danger')
            return redirect(url_for('manage_profile'))
        update_user(session['username'], updates)
        session['full_name'] = updates['full_name']
        log_activity(session['username'], 'update_profile', 'Profile updated')
        flash('Profile updated successfully!', 'success')
        return redirect(url_for('manage_profile'))

    return render_template('profile.html', user=user)


@app.route('/messages', methods=['GET', 'POST'])
@login_required
def messages_inbox():
    """Two-way messaging inbox and compose/reply view for all roles."""
    if request.method == 'POST':
        to_username = (request.form.get('to_username') or '').strip()
        subject = (request.form.get('subject') or '').strip()
        content = (request.form.get('content') or '').strip()
        rel_raw = (request.form.get('related_document_id') or '').strip()
        related_doc_id = int(rel_raw) if rel_raw.isdigit() else None

        recipient = get_user_by_username(to_username)
        if not recipient or to_username == session['username']:
            flash('Please select a valid recipient.', 'danger')
            return redirect(url_for('messages_inbox'))
        if not subject or not content:
            flash('Subject and message content are required.', 'danger')
            return redirect(url_for('messages_inbox'))

        create_message(session['username'], to_username, subject, content, related_doc_id)
        log_activity(session['username'], 'send_message', f'Sent message to {to_username}', related_doc_id)
        flash('Message sent successfully!', 'success')
        return redirect(url_for('messages_inbox'))

    received_messages = get_messages_for_user(session['username'])
    sent_messages = get_messages_by_user(session['username'])
    users = [u for u in get_all_active_users() if u['username'] != session['username']]
    return render_template(
        'messages.html',
        received_messages=received_messages,
        sent_messages=sent_messages,
        users=users,
    )


@app.route('/certificate/<int:doc_id>/<fmt>')
@login_required
def download_certificate(doc_id, fmt):
    """Download signed JSON or PDF ownership verification certificate."""
    document = get_ip_document_by_id(doc_id)
    if not document:
        flash('Document not found.', 'danger')
        return redirect(url_for('dashboard'))

    username = session['username']
    role = session.get('role')
    if role != 'patent_registrar' and username not in (document.get('creator_username'), document.get('owner_username')):
        flash('Access denied.', 'danger')
        return redirect(url_for('dashboard'))

    files = get_files_by_document(doc_id)
    ownership_history = get_ownership_history(doc_id)
    verification = _verify_document_chain(document, ownership_history, files)
    creator = get_user_by_username(document['creator_username'])
    owner = get_user_by_username(document['owner_username']) if document.get('owner_username') else None
    registrar = get_user_by_username(document['registrar_username']) if document.get('registrar_username') else None

    cert_data = build_certificate_payload(
        document, creator, owner, registrar, files, ownership_history, verification
    )
    slug = document.get('registration_number') or f'doc_{doc_id}'

    if fmt == 'json':
        import json
        return Response(
            json.dumps(cert_data, indent=2),
            mimetype='application/json',
            headers={'Content-Disposition': f'attachment; filename="{slug}_certificate.json"'},
        )
    if fmt == 'pdf':
        pdf_bytes = generate_certificate_pdf(cert_data)
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype='application/pdf',
            as_attachment=True,
            download_name=f'{slug}_certificate.pdf',
        )
    flash('Unsupported certificate format.', 'danger')
    return redirect(url_for('dashboard'))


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


@app.route('/ip-generator/edit/<int:doc_id>', methods=['GET', 'POST'])
@role_required('ip_generator')
def ip_edit_document(doc_id):
    """Allow revising draft or rejected IP documents with version tracking."""
    document = get_ip_document_by_id(doc_id)
    if not document or document['creator_username'] != session['username']:
        flash('Document not found or access denied.', 'danger')
        return redirect(url_for('ip_generator_dashboard'))

    if document['status'] not in ('draft', 'rejected'):
        flash('Only draft or rejected documents can be edited.', 'warning')
        return redirect(url_for('ip_view_submissions'))

    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        description = (request.form.get('description') or '').strip()
        document_type = (request.form.get('document_type') or '').strip()
        keywords = (request.form.get('keywords') or '').strip()

        if not all([title, description, document_type]):
            flash('Please fill in all required document fields.', 'danger')
            return render_template('ip_generator/edit_document.html', document=document, doc_id=doc_id)

        new_version = (document.get('version') or 1) + (1 if document['status'] == 'rejected' else 0)
        update_ip_document(doc_id, {
            'title': title,
            'description': description,
            'document_type': document_type,
            'keywords': keywords,
            'version': new_version,
            'status': 'draft',
        })
        log_activity(session['username'], 'edit_document', f'Edited IP document (v{new_version}): {title}', doc_id)
        flash(f'Document updated (v{new_version}). You can now upload files or resubmit for review.', 'success')
        return redirect(url_for('ip_view_submissions'))

    return render_template('ip_generator/edit_document.html', document=document, doc_id=doc_id)


@app.route('/ip-generator/upload/<int:doc_id>', methods=['GET', 'POST'])
@role_required('ip_generator')
def ip_upload_files(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document or document['creator_username'] != session['username']:
        flash('Document not found or access denied.', 'danger')
        return redirect(url_for('ip_generator_dashboard'))

    if request.method == 'POST':
        uploaded_files = [f for f in request.files.getlist('file') if f and f.filename]
        if not uploaded_files:
            flash('No file selected.', 'danger')
            return redirect(request.url)

        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        user_private_key = get_user_private_key(session['username'])
        system_keys = get_system_keys()

        saved_count = 0
        duplicate_detected = False
        rejected_names = []

        for file in uploaded_files:
            if not allowed_file(file.filename):
                rejected_names.append(file.filename)
                continue

            filename = secure_filename(file.filename)
            if not filename:
                rejected_names.append(file.filename)
                continue

            file_data = file.read()
            file_hash = hash_data_sha256(file_data)
            existing_matches = [m for m in get_files_by_hash(file_hash) if m['ip_document_id'] != doc_id]
            if existing_matches:
                duplicate_detected = True

            encrypted_data = encrypt_file(file_data, user_private_key, system_keys['public_key'])
            uploader_signature = sign_data(file_hash, user_private_key)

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
            saved_count += 1

        if rejected_names:
            flash(f'File type is not allowed for: {", ".join(rejected_names)}', 'danger')
        if duplicate_detected:
            flash('Warning: matching hash found in another existing submission (possible duplicate or prior art).', 'warning')
        if saved_count > 0:
            flash(f'{saved_count} file(s) uploaded, hashed, signed, and encrypted successfully!', 'success')
            return redirect(url_for('ip_view_submissions'))
        return redirect(request.url)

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
    q = (request.args.get('q') or '').strip()
    status = (request.args.get('status') or '').strip()
    doc_type = (request.args.get('document_type') or '').strip()

    documents = search_ip_documents(
        query_text=q,
        status=status,
        document_type=doc_type,
        creator_username=session['username'],
    )
    documents_with_files = []
    for doc in documents:
        doc_copy = dict(doc)
        doc_copy['files'] = get_files_by_document(doc.doc_id)
        doc_copy['doc_id'] = doc.doc_id
        documents_with_files.append(doc_copy)
    return render_template(
        'ip_generator/view_submissions.html',
        documents=documents_with_files,
        q=q,
        status=status,
        document_type=doc_type,
        document_types=DOCUMENT_TYPES,
    )


@app.route('/ip-generator/profile', methods=['GET', 'POST'])
@role_required('ip_generator')
def ip_manage_profile():
    if request.method == 'POST':
        return manage_profile()
    return redirect(url_for('manage_profile'))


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
            claim_code = secrets.token_hex(4).upper()
            approval_payload = f"approve:{doc_id}:{reg_number}:{document['creator_username']}:{session['username']}"
            registrar_private_key = get_user_private_key(session['username'])
            approval_signature = sign_data(approval_payload, registrar_private_key)
            update_ip_document(doc_id, {
                'status': 'approved',
                'registrar_username': session['username'],
                'registration_number': reg_number,
                'claim_code': claim_code,
                'approval_payload': approval_payload,
                'approval_signature': approval_signature,
            })
            log_activity(session['username'], 'approve_document', f'Approved document with reg number: {reg_number}', doc_id)
            create_message(
                session['username'],
                document['creator_username'],
                f'Patent Approved: {document["title"]} ({reg_number})',
                f'Your document has been approved. Registration #: {reg_number} | Authorized Claim Code: {claim_code}'
                + (f'\n\nComments: {comments}' if comments else ''),
                doc_id,
            )
            flash(f'Document approved! Registration Number: {reg_number} | Claim Code: {claim_code}', 'success')
        else:
            update_ip_document(doc_id, {'status': 'rejected', 'registrar_username': session['username']})
            log_activity(session['username'], 'reject_document', 'Document rejected', doc_id)
            if comments:
                create_message(session['username'], document['creator_username'], f'Review Comments: {document["title"]}', comments, doc_id)
            flash('Document rejected.', 'warning')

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
    q = (request.args.get('q') or '').strip()
    status = (request.args.get('status') or '').strip()
    doc_type = (request.args.get('document_type') or '').strip()

    all_docs = search_ip_documents(query_text=q, status=status, document_type=doc_type)
    docs_with_info = []
    for doc in all_docs:
        doc_copy = dict(doc)
        doc_copy['doc_id'] = doc.doc_id
        doc_copy['creator'] = get_user_by_username(doc['creator_username'])
        docs_with_info.append(doc_copy)
    return render_template(
        'registrar/manage_registry.html',
        documents=docs_with_info,
        q=q,
        status=status,
        document_type=doc_type,
        document_types=DOCUMENT_TYPES,
    )


@app.route('/registrar/communications')
@role_required('patent_registrar')
def registrar_communications():
    received_messages = get_messages_for_user(session['username'])
    sent_messages = get_messages_by_user(session['username'])
    secrets_list = get_shared_secrets_for_user(session['username'])
    return render_template(
        'registrar/communications.html',
        received_messages=received_messages,
        sent_messages=sent_messages,
        secrets=secrets_list,
    )


@app.route('/owner')
@role_required('patent_owner')
def owner_dashboard():
    owned_docs = get_ip_documents_by_owner(session['username'])
    approved_docs = [d for d in get_ip_documents_by_status('approved') if d.get('owner_username') is None]
    pending_transfers = []
    for t in get_pending_transfers_for_user(session['username']):
        doc = get_ip_document_by_id(t['ip_document_id'])
        item = dict(t)
        item['doc_id'] = t.doc_id
        item['document_title'] = doc['title'] if doc else f"Document #{t['ip_document_id']}"
        item['registration_number'] = doc.get('registration_number') if doc else None
        pending_transfers.append(item)
    return render_template(
        'owner/dashboard.html',
        owned_docs=owned_docs,
        approved_docs=approved_docs,
        pending_transfers=pending_transfers,
    )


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

    expected_code = (document.get('claim_code') or '').strip().upper()
    submitted_code = (request.form.get('claim_code') or '').strip().upper()
    if expected_code and submitted_code != expected_code:
        flash('Invalid claim code. Ask the IP Creator or Registrar for the authorized claim code.', 'danger')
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
    q = (request.args.get('q') or '').strip()
    doc_type = (request.args.get('document_type') or '').strip()

    owned_docs = search_ip_documents(
        query_text=q,
        document_type=doc_type,
        owner_username=session['username'],
    )
    docs_with_files = []
    for doc in owned_docs:
        doc_copy = dict(doc)
        doc_copy['files'] = get_files_by_document(doc.doc_id)
        doc_copy['doc_id'] = doc.doc_id
        docs_with_files.append(doc_copy)
    return render_template(
        'owner/view_patents.html',
        documents=docs_with_files,
        q=q,
        document_type=doc_type,
        document_types=DOCUMENT_TYPES,
        previewable_extensions=PREVIEWABLE_EXTENSIONS,
    )


def _load_and_decrypt_owned_file(file_id):
    file_record = get_file_by_id(file_id)
    if not file_record:
        return None, None, 'File not found.'

    document = get_ip_document_by_id(file_record['ip_document_id'])
    if not document or document.get('owner_username') != session['username']:
        return None, None, 'Access denied.'

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_record['encrypted_filename'])
    if not os.path.exists(file_path):
        return None, None, 'File not found on server.'

    with open(file_path, 'r', encoding='utf-8') as f:
        encrypted_data = f.read()

    uploader = get_user_by_username(file_record['uploader_username'])
    if not uploader:
        return None, None, 'Uploader record not found.'

    system_private_key = get_decrypted_system_key()
    for pub_key in get_user_public_keys(file_record['uploader_username']):
        try:
            decrypted_data = decrypt_file(encrypted_data, system_private_key, pub_key)
            expected_hash = file_record.get('file_hash')
            if expected_hash and hash_data_sha256(decrypted_data) != expected_hash:
                return None, None, 'File integrity check failed.'
            return file_record, decrypted_data, None
        except Exception:
            continue

    return None, None, 'Error decrypting file.'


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
    file_record, decrypted_data, err = _load_and_decrypt_owned_file(file_id)
    if err:
        flash(err, 'danger')
        return redirect(url_for('owner_view_patents'))

    log_activity(session['username'], 'download_decrypted', f'Downloaded decrypted file: {file_record["original_filename"]}')
    return send_file(
        io.BytesIO(decrypted_data),
        as_attachment=True,
        download_name=file_record['original_filename'],
    )


@app.route('/owner/preview/<int:file_id>')
@role_required('patent_owner')
def owner_preview_file(file_id):
    """Safely preview decrypted txt/image/PDF files inline."""
    file_record, decrypted_data, err = _load_and_decrypt_owned_file(file_id)
    if err:
        flash(err, 'danger')
        return redirect(url_for('owner_view_patents'))

    ext = file_record['original_filename'].rsplit('.', 1)[-1].lower() if '.' in file_record['original_filename'] else ''
    if ext not in PREVIEWABLE_EXTENSIONS:
        flash('Inline preview is only supported for TXT, PDF, PNG, and JPG files.', 'warning')
        return redirect(url_for('owner_view_patents'))

    mimetype, _ = mimetypes.guess_type(file_record['original_filename'])
    if ext == 'txt':
        mimetype = 'text/plain; charset=utf-8'
    resp = send_file(
        io.BytesIO(decrypted_data),
        mimetype=mimetype or 'application/octet-stream',
        as_attachment=False,
    )
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    log_activity(session['username'], 'preview_file', f'Previewed decrypted file: {file_record["original_filename"]}')
    return resp


@app.route('/owner/transfer/<int:doc_id>', methods=['GET', 'POST'])
@role_required('patent_owner')
def owner_transfer_ownership(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document or document['owner_username'] != session['username']:
        flash('Access denied.', 'danger')
        return redirect(url_for('owner_dashboard'))

    other_owners = [u for u in get_users_by_role('patent_owner') if u['username'] != session['username']]
    pending_for_doc = get_pending_transfers_by_document(doc_id)

    if request.method == 'POST':
        if pending_for_doc:
            flash('There is already a pending transfer request for this patent.', 'warning')
            return redirect(url_for('owner_dashboard'))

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

        create_transfer_request(doc_id, session['username'], new_owner, reason, signature, transfer_payload)
        log_activity(session['username'], 'initiate_transfer', f'Initiated ownership transfer to {new_owner}', doc_id)

        create_message(
            session['username'],
            new_owner,
            f'Pending Ownership Transfer: {document["title"]}',
            f'{session["username"]} initiated an ownership transfer of "{document["title"]}" to you. '
            f'Reason: {reason}. Visit your Owner Dashboard to accept and co-sign.',
            doc_id,
        )

        flash('Transfer request sent! The recipient must accept and co-sign to complete ownership transfer.', 'info')
        return redirect(url_for('owner_dashboard'))

    return render_template(
        'owner/transfer_ownership.html',
        document=document,
        other_owners=other_owners,
        pending_for_doc=pending_for_doc,
        doc_id=doc_id,
    )


@app.route('/owner/transfers/<int:transfer_id>/accept', methods=['POST'])
@role_required('patent_owner')
def owner_accept_transfer(transfer_id):
    req = get_transfer_request_by_id(transfer_id)
    if not req or req['to_username'] != session['username'] or req['status'] != 'pending':
        flash('Transfer request not found or already resolved.', 'danger')
        return redirect(url_for('owner_dashboard'))

    doc_id = req['ip_document_id']
    document = get_ip_document_by_id(doc_id)
    if not document or document.get('owner_username') != req['from_username']:
        resolve_transfer_request(transfer_id, 'rejected')
        flash('Transfer request is no longer valid.', 'danger')
        return redirect(url_for('owner_dashboard'))

    recipient_private_key = get_user_private_key(session['username'])
    cosign_payload = f"accept_transfer:{doc_id}:{req['from_username']}:{session['username']}:{req['reason']}"
    cosignature = sign_data(cosign_payload, recipient_private_key)

    update_ip_document(doc_id, {'owner_username': session['username']})
    create_ownership_record(
        doc_id,
        session['username'],
        req['from_username'],
        req['reason'],
        signature=req['initiator_signature'],
        signed_by=req['from_username'],
        payload=req['initiator_payload'],
        cosignature=cosignature,
        cosigned_by=session['username'],
    )
    resolve_transfer_request(transfer_id, 'accepted')
    log_activity(session['username'], 'accept_transfer', f'Accepted and co-signed transfer from {req["from_username"]}', doc_id)
    create_message(
        session['username'],
        req['from_username'],
        f'Transfer Accepted: {document["title"]}',
        f'{session["username"]} accepted and co-signed ownership transfer of "{document["title"]}".',
        doc_id,
    )

    flash('Ownership transfer accepted and co-signed!', 'success')
    return redirect(url_for('owner_dashboard'))


@app.route('/owner/transfers/<int:transfer_id>/reject', methods=['POST'])
@role_required('patent_owner')
def owner_reject_transfer(transfer_id):
    req = get_transfer_request_by_id(transfer_id)
    if not req or req['to_username'] != session['username'] or req['status'] != 'pending':
        flash('Transfer request not found or already resolved.', 'danger')
        return redirect(url_for('owner_dashboard'))

    resolve_transfer_request(transfer_id, 'rejected')
    log_activity(session['username'], 'reject_transfer', f'Declined transfer from {req["from_username"]}', req['ip_document_id'])
    create_message(
        session['username'],
        req['from_username'],
        'Transfer Declined',
        f'{session["username"]} declined the ownership transfer request.',
        req['ip_document_id'],
    )
    flash('Ownership transfer declined.', 'info')
    return redirect(url_for('owner_dashboard'))


@app.route('/owner/history/<int:doc_id>')
@role_required('patent_owner')
def owner_document_history(doc_id):
    document = get_ip_document_by_id(doc_id)
    if not document or document['owner_username'] != session['username']:
        flash('Access denied.', 'danger')
        return redirect(url_for('owner_dashboard'))

    ownership_history = get_ownership_history(doc_id)
    activity_log = get_activity_log_for_document(doc_id)
    audit_chain = verify_audit_chain()

    return render_template(
        'owner/document_history.html',
        document=document,
        ownership_history=ownership_history,
        activity_log=activity_log,
        audit_chain=audit_chain,
        doc_id=doc_id,
    )


@app.route('/owner/secrets')
@role_required('patent_owner')
def owner_secrets():
    secrets_list = get_shared_secrets_for_user(session['username'])
    messages = get_messages_for_user(session['username'])
    return render_template('owner/secrets.html', secrets=secrets_list, messages=messages)


@app.route('/messages/<int:msg_id>/read', methods=['POST'])
@login_required
def read_message(msg_id):
    msg = get_message_by_id(msg_id)
    if not msg or msg['to_username'] != session['username']:
        flash('Message not found or access denied.', 'danger')
        return redirect(url_for('dashboard'))

    mark_message_as_read(msg_id)
    flash('Message marked as read.', 'info')
    if request.referrer and '/messages' in request.referrer:
        return redirect(url_for('messages_inbox'))
    if session.get('role') == 'patent_registrar':
        return redirect(url_for('registrar_communications'))
    if session.get('role') == 'patent_owner':
        return redirect(url_for('owner_secrets'))
    return redirect(url_for('messages_inbox'))


@app.route('/decrypt-secret/<int:secret_id>')
@login_required
def decrypt_secret(secret_id):
    secret = get_secret_by_id(secret_id)
    if not secret or secret['to_username'] != session['username']:
        return jsonify({'error': 'Access denied'}), 403

    user_private_key = get_user_private_key(session['username'])
    if not user_private_key:
        return jsonify({'error': 'Decryption failed'}), 500

    for sender_pub in get_user_public_keys(secret['from_username']):
        try:
            decrypted = decrypt_file(secret['secret_data'], user_private_key, sender_pub)
            mark_secret_as_read(secret_id)
            return jsonify({'decrypted': decrypted.decode('utf-8')})
        except Exception:
            continue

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
