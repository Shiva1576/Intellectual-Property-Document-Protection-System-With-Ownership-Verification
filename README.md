# Intellectual Property Document Protection System With Ownership Verification
> A secure, web-based platform for managing digital IP assets and verifying ownership workflows — built with Flask, TinyDB, and ECC + AES-GCM cryptography.

---

## Abstract
The Intellectual Property (IP) Document Protection System is a web-based platform designed to address digital IP security, tampering, and ownership verification challenges. Developed with Python and Flask, it combines role-based access control (IP Generators, Patent Registrars, Patent Owners) with Elliptic Curve Cryptography (ECC `SECP256R1`), AES-GCM authenticated encryption, and ECDSA digital signatures for uploaded documents, registrar approvals, and ownership claims/transfers.

---

## Features

- **AES-GCM Encryption** — Uploaded documents and shared secrets are encrypted with authenticated encryption (ECDH key derivation + HKDF-SHA256 + AES-GCM).
- **Encrypted Key Storage** — User and system ECC private keys are encrypted at rest using PBKDF2-SHA256 + AES-GCM.
- **ECDSA Ownership Verification** — Uploaded file hashes, registrar approvals, ownership claims, and ownership transfers are digitally signed and verified on the ownership verification view.
- **Role-Based Access Control & CSRF Protection** — Enforces role boundaries across `ip_generator`, `patent_registrar`, and `patent_owner` accounts and protects all state-changing forms with CSRF tokens.
- **Audit Logging** — Records system events (signups, logins, uploads, approvals, claims, and transfers) in TinyDB with thread-safe locking.

---

## Roles

| Role | Capabilities |
|------|--------------|
| **IP Generator** | Create IP records, upload encrypted & signed files, share documents/secrets with registrars, and track submission status. |
| **Patent Registrar** | Review submitted IP documents, sign approvals/rejections, verify cryptographic ownership chains, and manage the registry. |
| **Patent Owner** | Claim unclaimed approved patents, download encrypted or integrity-verified decrypted files, transfer ownership, and inspect history. |

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Python, Flask, Flask-WTF |
| Database | TinyDB (`data/ip_system.json`) |
| Cryptography | ECC (`SECP256R1` ECDH / ECDSA), AES-GCM (`cryptography`) |
| Frontend | HTML, CSS, Bootstrap 5, Jinja2 |

---

## Project Structure

```
Intellectual-Property-Document-Protection-System-With-Ownership-Verification/
├── app.py                # Main Flask application, routes, auth, CSRF, verification
├── database.py           # Thread-safe TinyDB handlers and encrypted key persistence
├── crypto_utils.py       # ECC, AES-GCM, ECDSA, and SHA-256 helpers
├── requirements.txt      # Python dependencies
├── tests/                # Unit and integration tests
├── static/
│   ├── css/style.css
│   └── uploads/          # Encrypted uploaded files (gitignored)
└── templates/            # Jinja2 templates for all roles
```

---

## Installation & Setup

### Prerequisites

- Python 3.8+
- pip

### 1. Clone the repository

```bash
git clone https://github.com/Shiva1576/Intellectual-Property-Document-Protection-System-With-Ownership-Verification.git
cd Intellectual-Property-Document-Protection-System-With-Ownership-Verification
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the application

```bash
python app.py
```

By default the app runs on `http://127.0.0.1:5000` (bound to `0.0.0.0:5000`) with `debug=False`. Set `FLASK_DEBUG=true` for local development debugging and `SESSION_SECRET` / `SYSTEM_KEY_SECRET` in production.

> **Note:** TinyDB is a single-file JSON store; if running with Gunicorn, use a single worker (`gunicorn -w 1 app:app`).

### 4. Run tests

```bash
python -m unittest discover -s tests -v
```
