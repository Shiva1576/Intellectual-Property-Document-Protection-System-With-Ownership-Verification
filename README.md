# Intellectual Property Document Protection System With Ownership Verification
> A secure, web-based platform for managing digital IP assets and verifying ownership workflows — built with Flask, SQLite/SQLAlchemy, and ECC (`SECP256R1`) + AES-GCM cryptography.

---

## Features

- **SQLite / SQLAlchemy Persistence:** Thread- and multi-worker-safe relational database (`data/ip_system.db` in WAL mode) with encrypted ECC private keys at rest (`PBKDF2-SHA256` + `AES-GCM`).
- **Cryptographic Proof & Verification:**
  - **Public Verification Portal (`/verify`):** Unauthenticated lookup by `registration_number` or uploaded file SHA-256 digest.
  - **Downloadable Certificates (`/certificate/<id>/pdf` & `/json`):** Signed PDF certificates and JSON proof bundles.
  - **Hash-Chained Audit & Ownership Ledgers:** SHA-256 hash-chaining across `activity_log` and `ownership` records to detect tampering.
  - **Duplicate / Prior-Art Hash Detection:** Checks uploaded SHA-256 digests against previously registered files.
- **Workflow & Ownership Controls:**
  - **Multi-File Upload & Safe Preview:** Upload multiple encrypted/signed files and preview decrypted `txt`/`pdf`/`png`/`jpg` files inline.
  - **Rejected Document Revision & Resubmission:** Revise rejected documents with automatic version tracking (`v1`, `v2`, ...) and resubmit.
  - **Authorized Claim Codes:** Registrar approval generates a claim code required to claim ownership.
  - **Two-Step Co-Signed Ownership Transfers:** Initiated transfers remain pending until the recipient `patent_owner` accepts and co-signs.
  - **Two-Way Inbox (`/messages`):** Direct messaging across all three roles.
- **Search, Filtering & Account Security:** Search/filter registry and submissions, CSRF protection (`Flask-WTF`), password updates, and ECC keypair rotation (`/profile`) preserving historical public keys for signature verification.

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Python, Flask, Flask-WTF, SQLAlchemy (SQLite WAL) |
| Cryptography | ECC (`SECP256R1` ECDH / ECDSA), AES-GCM (`cryptography`), SHA-256 |
| Certificates | ReportLab (`reportlab`) |
| Frontend | HTML, CSS, Bootstrap 5, Jinja2 |

---

## Installation & Setup

```bash
git clone https://github.com/Shiva1576/Intellectual-Property-Document-Protection-System-With-Ownership-Verification.git
cd Intellectual-Property-Document-Protection-System-With-Ownership-Verification
pip install -r requirements.txt
python app.py
```

By default the app runs at `http://127.0.0.1:5000` with `debug=False`. Set `FLASK_DEBUG=true` for local debugging, and set `SESSION_SECRET` and `SYSTEM_KEY_SECRET` in production. Multi-worker Gunicorn is supported (`gunicorn -w 4 app:app`).

### Run Tests

```bash
python -m unittest discover -s tests -v
```
