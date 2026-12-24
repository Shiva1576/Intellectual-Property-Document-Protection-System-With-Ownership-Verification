import io
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.pdfgen import canvas


def build_certificate_payload(document, creator, owner, registrar, files, ownership_history, verification):
    """Build a structured JSON-serializable ownership verification proof bundle."""
    return {
        'generated_at': datetime.now().isoformat(),
        'document_id': document.get('id'),
        'registration_number': document.get('registration_number'),
        'title': document.get('title'),
        'document_type': document.get('document_type'),
        'version': document.get('version', 1),
        'status': document.get('status'),
        'created_at': document.get('created_at'),
        'creator': {
            'username': creator.get('username') if creator else document.get('creator_username'),
            'full_name': creator.get('full_name') if creator else None,
            'organization': creator.get('organization') if creator else None,
            'public_key': creator.get('public_key') if creator else None,
        },
        'registrar': {
            'username': registrar.get('username') if registrar else document.get('registrar_username'),
            'full_name': registrar.get('full_name') if registrar else None,
        },
        'current_owner': {
            'username': owner.get('username') if owner else document.get('owner_username'),
            'full_name': owner.get('full_name') if owner else None,
            'organization': owner.get('organization') if owner else None,
        } if document.get('owner_username') else None,
        'approval_signature': document.get('approval_signature'),
        'files': [
            {
                'filename': f.get('original_filename'),
                'size_bytes': f.get('file_size'),
                'sha256': f.get('file_hash'),
                'uploader_signature': f.get('uploader_signature'),
                'uploaded_at': f.get('uploaded_at'),
            }
            for f in files
        ],
        'ownership_history': [
            {
                'owner_username': r.get('owner_username'),
                'previous_owner': r.get('previous_owner'),
                'reason': r.get('transfer_reason'),
                'signed_by': r.get('signed_by'),
                'signature': r.get('signature'),
                'cosigned_by': r.get('cosigned_by'),
                'cosignature': r.get('cosignature'),
                'entry_hash': r.get('entry_hash'),
                'transferred_at': r.get('transferred_at'),
            }
            for r in ownership_history
        ],
        'verification': verification,
    }


def generate_certificate_pdf(cert_data):
    """Render an IP Registration & Cryptographic Ownership Certificate to PDF bytes."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=LETTER)
    width, height = LETTER

    # Header band
    c.setFillColor(colors.HexColor('#111827'))
    c.rect(0, height - 95, width, 95, fill=1, stroke=0)
    c.setFillColor(colors.HexColor('#e8b84b'))
    c.setFont('Helvetica-Bold', 18)
    c.drawString(48, height - 45, 'INTELLECTUAL PROPERTY OWNERSHIP CERTIFICATE')
    c.setFillColor(colors.white)
    c.setFont('Helvetica', 10)
    c.drawString(
        48,
        height - 68,
        f"Registration #: {cert_data.get('registration_number') or 'Pending'}   |   "
        f"Status: {(cert_data.get('status') or '').upper()}   |   "
        f"Version: v{cert_data.get('version', 1)}",
    )

    y = height - 130
    c.setFillColor(colors.HexColor('#111827'))
    c.setFont('Helvetica-Bold', 13)
    c.drawString(48, y, cert_data.get('title') or 'Untitled Document')
    y -= 18

    c.setFont('Helvetica', 10)
    c.setFillColor(colors.HexColor('#4b5563'))
    c.drawString(48, y, f"Type: {cert_data.get('document_type')}   |   Created: {(cert_data.get('created_at') or '')[:19]}")
    y -= 24

    ver = cert_data.get('verification', {})
    verified = ver.get('cryptographically_verified', False)
    c.setFillColor(colors.HexColor('#065f46') if verified else colors.HexColor('#92400e'))
    c.setFont('Helvetica-Bold', 11)
    c.drawString(
        48,
        y,
        f"Cryptographic Verification: {'CRYPTOGRAPHICALLY VERIFIED (ECDSA SECP256R1)' if verified else 'UNVERIFIED / PARTIAL'}",
    )
    y -= 26

    def draw_kv(label, value):
        nonlocal y
        if y < 90:
            c.showPage()
            y = height - 50
        c.setFillColor(colors.HexColor('#374151'))
        c.setFont('Helvetica-Bold', 10)
        c.drawString(48, y, f"{label}:")
        c.setFont('Helvetica', 10)
        c.drawString(185, y, str(value or 'N/A')[:75])
        y -= 16

    creator = cert_data.get('creator') or {}
    registrar = cert_data.get('registrar') or {}
    owner = cert_data.get('current_owner') or {}

    draw_kv('Original Creator', f"{creator.get('full_name') or creator.get('username')} ({creator.get('username')})")
    draw_kv('Creator Organization', creator.get('organization') or 'Independent')
    draw_kv('Approving Registrar', registrar.get('full_name') or registrar.get('username') or 'N/A')
    draw_kv('Current Legal Owner', f"{owner.get('full_name') or owner.get('username')} ({owner.get('username')})" if owner else 'Unclaimed')
    draw_kv('Audit Ledger Integrity', 'Valid' if (ver.get('audit_chain') or {}).get('valid') else 'Warning')
    y -= 10

    c.setFont('Helvetica-Bold', 11)
    c.setFillColor(colors.HexColor('#111827'))
    c.drawString(48, y, 'Protected File Hashes (SHA-256)')
    y -= 16
    c.setFont('Helvetica', 9)
    for f in cert_data.get('files', []):
        if y < 80:
            c.showPage()
            y = height - 50
        c.drawString(56, y, f"- {f.get('filename')} ({f.get('size_bytes')} bytes): {f.get('sha256') or 'N/A'}")
        y -= 14

    y -= 10
    c.setFont('Helvetica-Bold', 11)
    c.drawString(48, y, 'Ownership Chain')
    y -= 16
    c.setFont('Helvetica', 9)
    for idx, rec in enumerate(cert_data.get('ownership_history', []), start=1):
        if y < 80:
            c.showPage()
            y = height - 50
        prev = rec.get('previous_owner') or 'Initial Claim'
        cosigned = f" | Co-signed by {rec.get('cosigned_by')}" if rec.get('cosigned_by') else ''
        c.drawString(
            56,
            y,
            f"{idx}. {rec.get('owner_username')} (from: {prev}) - {(rec.get('transferred_at') or '')[:19]}{cosigned}",
        )
        y -= 14

    c.setFont('Helvetica-Oblique', 8)
    c.setFillColor(colors.HexColor('#6b7280'))
    c.drawString(48, 36, f"Generated {cert_data.get('generated_at')} | IP Document Protection System")

    c.save()
    return buf.getvalue()
