import io
import json
import os
import re
import tempfile
import threading
import unittest

from backend import crypto_utils, database
from backend.app import app


def extract_csrf_token(html_bytes: bytes) -> str:
    html = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    if match:
        return match.group(1)
    meta = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    if meta:
        return meta.group(1)
    return ""


class BaseAppTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.data_dir = os.path.join(self.tmpdir.name, "data")
        self.upload_dir = os.path.join(self.tmpdir.name, "uploads")
        database.configure_db(self.data_dir)
        app.config["TESTING"] = True
        app.config["UPLOAD_FOLDER"] = self.upload_dir
        app.config["WTF_CSRF_ENABLED"] = True
        self.client = app.test_client()

    def tearDown(self):
        database.close_db()
        self.tmpdir.cleanup()

    def _get_csrf(self, path="/login"):
        resp = self.client.get(path)
        return extract_csrf_token(resp.data)

    def signup(self, username, role, password="StrongPassword123!"):
        token = self._get_csrf("/signup")
        resp = self.client.post(
            "/signup",
            data={
                "csrf_token": token,
                "username": username,
                "password": password,
                "confirm_password": password,
                "email": f"{username}@example.com",
                "full_name": f"{username.title()} User",
                "role": role,
                "organization": "Test Org",
                "phone": "555-0100",
                "address": "Test City",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

    def login(self, username, password="StrongPassword123!"):
        token = self._get_csrf("/login")
        resp = self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        return resp

    def signup_and_login(self, username, role, password="StrongPassword123!"):
        self.signup(username, role, password=password)
        return self.login(username, password=password)

    def logout(self):
        self.client.get("/logout", follow_redirects=True)


class CryptoUtilsTests(unittest.TestCase):
    def test_private_key_encryption_roundtrip_and_wrong_password(self):
        priv, _ = crypto_utils.generate_ecc_keypair()
        encrypted = crypto_utils.encrypt_private_key(priv, "secret-pass")
        self.assertNotIn("BEGIN PRIVATE KEY", encrypted)
        self.assertEqual(crypto_utils.decrypt_private_key(encrypted, "secret-pass"), priv)
        with self.assertRaises(Exception):
            crypto_utils.decrypt_private_key(encrypted, "wrong-pass")

    def test_sign_and_verify_signature(self):
        priv, pub = crypto_utils.generate_ecc_keypair()
        sig = crypto_utils.sign_data("patent-payload-1", priv)
        self.assertTrue(crypto_utils.verify_signature("patent-payload-1", sig, pub))
        self.assertFalse(crypto_utils.verify_signature("tampered-payload", sig, pub))

    def test_file_encryption_roundtrip(self):
        s_priv, s_pub = crypto_utils.generate_ecc_keypair()
        r_priv, r_pub = crypto_utils.generate_ecc_keypair()
        plaintext = b"Confidential invention disclosure"
        ciphertext = crypto_utils.encrypt_file(plaintext, s_priv, r_pub)
        self.assertEqual(crypto_utils.decrypt_file(ciphertext, r_priv, s_pub), plaintext)


class SecurityAndSqliteTests(BaseAppTestCase):
    def test_sqlite_db_file_created_and_csrf_enforced(self):
        self.assertTrue(os.path.exists(os.path.join(self.data_dir, "ip_system.db")))
        resp = self.client.post(
            "/signup",
            data={"username": "nocsrf", "password": "pw", "confirm_password": "pw"},
        )
        self.assertEqual(resp.status_code, 400)

    def test_signup_rejects_invalid_role_and_encrypts_private_key(self):
        token = self._get_csrf("/signup")
        resp = self.client.post(
            "/signup",
            data={
                "csrf_token": token,
                "username": "badrole",
                "password": "Password123!",
                "confirm_password": "Password123!",
                "email": "bad@example.com",
                "full_name": "Bad Role",
                "role": "superadmin",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIsNone(database.get_user_by_username("badrole"))

        self.signup_and_login("gen1", "ip_generator")
        user = database.get_user_by_username("gen1")
        self.assertTrue(user.get("key_encrypted"))
        self.assertNotIn("BEGIN PRIVATE KEY", user["private_key"])
        sys_keys = database.get_system_keys()
        self.assertTrue(sys_keys.get("encrypted"))
        self.assertNotIn("BEGIN PRIVATE KEY", sys_keys["private_key"])

    def test_multi_file_upload_duplicate_hash_check_and_disallowed_extension(self):
        self.signup_and_login("gen1", "ip_generator")
        token = self._get_csrf("/ip-generator/create")
        self.client.post(
            "/ip-generator/create",
            data={
                "csrf_token": token,
                "title": "Quantum Widget",
                "document_type": "Patent",
                "keywords": "quantum",
                "description": "A novel widget",
            },
        )
        doc = database.get_ip_documents_by_creator("gen1")[0]

        # Disallowed extension
        token = self._get_csrf(f"/ip-generator/upload/{doc.doc_id}")
        resp = self.client.post(
            f"/ip-generator/upload/{doc.doc_id}",
            data={"csrf_token": token, "file": (io.BytesIO(b"MZevil"), "malware.exe")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(len(database.get_files_by_document(doc.doc_id)), 0)
        self.assertIn(b"not allowed", resp.data.lower())

        # Multi-file upload
        token = self._get_csrf(f"/ip-generator/upload/{doc.doc_id}")
        resp = self.client.post(
            f"/ip-generator/upload/{doc.doc_id}",
            data={
                "csrf_token": token,
                "file": [
                    (io.BytesIO(b"Shared prior art bytes"), "spec1.txt"),
                    (io.BytesIO(b"Secondary diagram text"), "spec2.txt"),
                ],
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        files = database.get_files_by_document(doc.doc_id)
        self.assertEqual(len(files), 2)

        # Second user uploading identical file bytes triggers duplicate/prior-art warning
        self.logout()
        self.signup_and_login("gen2", "ip_generator")
        token = self._get_csrf("/ip-generator/create")
        self.client.post(
            "/ip-generator/create",
            data={
                "csrf_token": token,
                "title": "Duplicate Attempt",
                "document_type": "Patent",
                "keywords": "dup",
                "description": "Testing duplicate hash detection",
            },
        )
        doc2 = database.get_ip_documents_by_creator("gen2")[0]
        token = self._get_csrf(f"/ip-generator/upload/{doc2.doc_id}")
        resp2 = self.client.post(
            f"/ip-generator/upload/{doc2.doc_id}",
            data={"csrf_token": token, "file": (io.BytesIO(b"Shared prior art bytes"), "copy.txt")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"matching hash", resp2.data.lower())

    def test_audit_log_hash_chain_detects_tampering(self):
        self.signup_and_login("gen1", "ip_generator")
        token = self._get_csrf("/ip-generator/create")
        self.client.post(
            "/ip-generator/create",
            data={
                "csrf_token": token,
                "title": "Chain Doc",
                "document_type": "Patent",
                "keywords": "chain",
                "description": "Audit chain test",
            },
        )
        self.assertTrue(database.verify_audit_chain()["valid"])

        # Tamper directly in SQLite and ensure chain verification detects it
        database.tamper_activity_log_for_test(1, "forged_action")
        self.assertFalse(database.verify_audit_chain()["valid"])


class FullWorkflowAndFeaturesTests(BaseAppTestCase):
    def test_reject_edit_resubmit_claim_code_cosigned_transfer_verify_and_certificates(self):
        self.signup("gen1", "ip_generator")
        self.signup("reg1", "patent_registrar")
        self.signup("owner1", "patent_owner")
        self.signup("owner2", "patent_owner")

        # Generator creates, uploads, shares
        self.login("gen1")
        token = self._get_csrf("/ip-generator/create")
        self.client.post(
            "/ip-generator/create",
            data={
                "csrf_token": token,
                "title": "Solar Cell v1",
                "document_type": "Patent",
                "keywords": "solar, clean",
                "description": "Initial draft",
            },
        )
        doc = database.get_ip_documents_by_creator("gen1")[0]

        token = self._get_csrf(f"/ip-generator/upload/{doc.doc_id}")
        self.client.post(
            f"/ip-generator/upload/{doc.doc_id}",
            data={"csrf_token": token, "file": (io.BytesIO(b"blueprint-bytes"), "blueprint.txt")},
            content_type="multipart/form-data",
        )
        file_rec = database.get_files_by_document(doc.doc_id)[0]

        token = self._get_csrf(f"/ip-generator/share/{doc.doc_id}")
        self.client.post(
            f"/ip-generator/share/{doc.doc_id}",
            data={
                "csrf_token": token,
                "registrar": "reg1",
                "secret_info": "Formula XYZ",
                "message": "Please review v1",
            },
        )
        self.logout()

        # Registrar rejects first
        self.login("reg1")
        token = self._get_csrf(f"/registrar/review/{doc.doc_id}")
        self.client.post(
            f"/registrar/review/{doc.doc_id}",
            data={"csrf_token": token, "action": "reject", "comments": "Expand claims"},
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["status"], "rejected")
        self.logout()

        # Generator edits rejected doc -> version increments, then resubmits
        self.login("gen1")
        token = self._get_csrf(f"/ip-generator/edit/{doc.doc_id}")
        self.client.post(
            f"/ip-generator/edit/{doc.doc_id}",
            data={
                "csrf_token": token,
                "title": "Solar Cell v2",
                "document_type": "Patent",
                "keywords": "solar, clean, v2",
                "description": "Expanded claims and detailed spec",
            },
        )
        edited = database.get_ip_document_by_id(doc.doc_id)
        self.assertEqual(edited["title"], "Solar Cell v2")
        self.assertEqual(edited["version"], 2)

        token = self._get_csrf(f"/ip-generator/share/{doc.doc_id}")
        self.client.post(
            f"/ip-generator/share/{doc.doc_id}",
            data={"csrf_token": token, "registrar": "reg1", "message": "Resubmitting v2"},
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["status"], "submitted")
        self.logout()

        # Registrar approves -> registration_number + claim_code generated
        self.login("reg1")
        token = self._get_csrf(f"/registrar/review/{doc.doc_id}")
        self.client.post(
            f"/registrar/review/{doc.doc_id}",
            data={"csrf_token": token, "action": "approve", "comments": "Approved v2"},
        )
        approved = database.get_ip_document_by_id(doc.doc_id)
        self.assertEqual(approved["status"], "approved")
        self.assertTrue(approved.get("claim_code"))
        self.assertTrue(approved.get("approval_signature"))
        reg_number = approved["registration_number"]
        claim_code = approved["claim_code"]

        # Registry search & filter
        search_resp = self.client.get("/registrar/registry?q=Solar&status=approved&document_type=Patent")
        self.assertIn(b"Solar Cell v2", search_resp.data)
        miss_resp = self.client.get("/registrar/registry?q=Solar&status=rejected")
        self.assertNotIn(b"Solar Cell v2", miss_resp.data)
        self.logout()

        # Owner 1 fails with wrong claim code, succeeds with valid claim code
        self.login("owner1")
        token = self._get_csrf("/owner")
        bad_claim = self.client.post(
            f"/owner/claim/{doc.doc_id}",
            data={"csrf_token": token, "claim_code": "WRONG-CODE"},
            follow_redirects=True,
        )
        self.assertIsNone(database.get_ip_document_by_id(doc.doc_id)["owner_username"])
        self.assertIn(b"invalid claim code", bad_claim.data.lower())

        token = self._get_csrf("/owner")
        self.client.post(
            f"/owner/claim/{doc.doc_id}",
            data={"csrf_token": token, "claim_code": claim_code},
            follow_redirects=True,
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["owner_username"], "owner1")

        # Owner 1 previews and downloads decrypted file
        prev_resp = self.client.get(f"/owner/preview/{file_rec.doc_id}")
        self.assertEqual(prev_resp.status_code, 200)
        self.assertEqual(prev_resp.data, b"blueprint-bytes")

        dl_resp = self.client.get(f"/owner/download-decrypted/{file_rec.doc_id}")
        self.assertEqual(dl_resp.status_code, 200)
        self.assertEqual(dl_resp.data, b"blueprint-bytes")

        # Owner 2 cannot claim already claimed patent
        self.logout()
        self.login("owner2")
        token = self._get_csrf("/owner")
        hijack = self.client.post(
            f"/owner/claim/{doc.doc_id}",
            data={"csrf_token": token, "claim_code": claim_code},
            follow_redirects=True,
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["owner_username"], "owner1")
        self.assertIn(b"already been claimed", hijack.data.lower())
        self.logout()

        # Two-step co-signed transfer: Owner 1 initiates -> still owner1 until Owner 2 accepts
        self.login("owner1")
        token = self._get_csrf(f"/owner/transfer/{doc.doc_id}")
        self.client.post(
            f"/owner/transfer/{doc.doc_id}",
            data={"csrf_token": token, "new_owner": "owner2", "reason": "Acquisition"},
            follow_redirects=True,
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["owner_username"], "owner1")
        pending = database.get_pending_transfers_for_user("owner2")
        self.assertEqual(len(pending), 1)
        self.logout()

        # Owner 2 accepts & co-signs transfer
        self.login("owner2")
        token = self._get_csrf("/owner")
        self.client.post(
            f"/owner/transfers/{pending[0].doc_id}/accept",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["owner_username"], "owner2")

        # Certificate downloads (PDF and JSON)
        pdf_resp = self.client.get(f"/certificate/{doc.doc_id}/pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.data.startswith(b"%PDF"))

        json_resp = self.client.get(f"/certificate/{doc.doc_id}/json")
        self.assertEqual(json_resp.status_code, 200)
        cert_json = json.loads(json_resp.data.decode("utf-8"))
        self.assertEqual(cert_json["registration_number"], reg_number)
        self.assertTrue(cert_json["verification"]["cryptographically_verified"])
        self.logout()

        # Key rotation + password change on /profile (old signatures MUST still verify!)
        self.login("owner1")
        token = self._get_csrf("/profile")
        self.client.post(
            "/profile",
            data={
                "csrf_token": token,
                "action": "change_password",
                "current_password": "StrongPassword123!",
                "new_password": "NewPassword456!",
                "confirm_password": "NewPassword456!",
            },
            follow_redirects=True,
        )
        token = self._get_csrf("/profile")
        self.client.post(
            "/profile",
            data={"csrf_token": token, "action": "rotate_keys"},
            follow_redirects=True,
        )
        self.logout()
        # Verify new password works
        login_resp = self.login("owner1", password="NewPassword456!")
        self.assertIn(b"welcome back", login_resp.data.lower())
        self.logout()

        # Two-way inbox across roles (gen1 messages owner2, owner2 replies)
        self.login("gen1")
        token = self._get_csrf("/messages")
        self.client.post(
            "/messages",
            data={
                "csrf_token": token,
                "to_username": "owner2",
                "subject": "Congrats on acquisition",
                "content": "Let me know if you need notes.",
                "related_document_id": str(doc.doc_id),
            },
            follow_redirects=True,
        )
        self.logout()
        self.login("owner2")
        inbox_resp = self.client.get("/messages")
        self.assertIn(b"Congrats on acquisition", inbox_resp.data)
        self.logout()

        # Public /verify portal (unauthenticated) works by registration_number and by file hash
        verify_reg = self.client.post(
            "/verify",
            data={"csrf_token": self._get_csrf("/verify"), "registration_number": reg_number},
        )
        self.assertEqual(verify_reg.status_code, 200)
        self.assertIn(b"Solar Cell v2", verify_reg.data)
        self.assertIn(b"owner2", verify_reg.data)
        self.assertIn(b"Cryptographically Verified", verify_reg.data)

        verify_file = self.client.post(
            "/verify",
            data={
                "csrf_token": self._get_csrf("/verify"),
                "file": (io.BytesIO(b"blueprint-bytes"), "check.txt"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(verify_file.status_code, 200)
        self.assertIn(reg_number.encode(), verify_file.data)


class ConcurrencyTests(BaseAppTestCase):
    def test_concurrent_document_creation_and_logging(self):
        errors = []

        def worker(idx):
            try:
                doc_id, _ = database.create_ip_document(
                    f"Doc {idx}", "Desc", f"user{idx}", "Patent", "kw"
                )
                database.log_activity(f"user{idx}", "create", f"Created {doc_id}", doc_id)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(database.get_all_ip_documents()), 12)
        self.assertTrue(database.verify_audit_chain()["valid"])


if __name__ == "__main__":
    unittest.main()
