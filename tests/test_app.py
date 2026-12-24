import io
import os
import re
import tempfile
import threading
import unittest

import crypto_utils
import database
from app import app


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

    def signup_and_login(self, username, role, password="StrongPassword123!"):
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
        token = self._get_csrf("/login")
        resp = self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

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


class SecurityAndValidationTests(BaseAppTestCase):
    def test_csrf_protection_blocks_missing_token(self):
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

    def test_upload_creates_folder_rejects_disallowed_extension_and_signs_valid_file(self):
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
            follow_redirects=True,
        )
        doc = database.get_ip_documents_by_creator("gen1")[0]

        # Disallowed extension should not save and should flash warning/danger
        token = self._get_csrf(f"/ip-generator/upload/{doc.doc_id}")
        resp = self.client.post(
            f"/ip-generator/upload/{doc.doc_id}",
            data={
                "csrf_token": token,
                "file": (io.BytesIO(b"MZevil"), "malware.exe"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(database.get_files_by_document(doc.doc_id)), 0)
        self.assertIn(b"not allowed", resp.data.lower())

        # Valid upload should auto-create UPLOAD_FOLDER, encrypt, hash, and sign
        token = self._get_csrf(f"/ip-generator/upload/{doc.doc_id}")
        resp = self.client.post(
            f"/ip-generator/upload/{doc.doc_id}",
            data={
                "csrf_token": token,
                "file": (io.BytesIO(b"Patent specification text"), "spec.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        files = database.get_files_by_document(doc.doc_id)
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].get("file_hash"))
        self.assertTrue(files[0].get("uploader_signature"))

    def test_share_with_invalid_registrar_fails_gracefully(self):
        self.signup_and_login("gen1", "ip_generator")
        token = self._get_csrf("/ip-generator/create")
        self.client.post(
            "/ip-generator/create",
            data={
                "csrf_token": token,
                "title": "Doc 1",
                "document_type": "Patent",
                "keywords": "",
                "description": "Desc",
            },
        )
        doc = database.get_ip_documents_by_creator("gen1")[0]
        token = self._get_csrf(f"/ip-generator/share/{doc.doc_id}")
        resp = self.client.post(
            f"/ip-generator/share/{doc.doc_id}",
            data={
                "csrf_token": token,
                "registrar": "nonexistent_reg",
                "secret_info": "top secret",
                "message": "please review",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        updated = database.get_ip_document_by_id(doc.doc_id)
        self.assertEqual(updated["status"], "draft")


class OwnershipAndVerificationWorkflowTests(BaseAppTestCase):
    def test_full_signed_lifecycle_prevents_hijack_and_verifies_signatures(self):
        # Create generator, registrar, owner1, owner2
        self.signup_and_login("gen1", "ip_generator")
        self.logout()
        self.signup_and_login("reg1", "patent_registrar")
        self.logout()
        self.signup_and_login("owner1", "patent_owner")
        self.logout()
        self.signup_and_login("owner2", "patent_owner")
        self.logout()

        # Generator creates doc, uploads file, shares with reg1
        token = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={"csrf_token": token, "username": "gen1", "password": "StrongPassword123!"},
        )
        token = self._get_csrf("/ip-generator/create")
        self.client.post(
            "/ip-generator/create",
            data={
                "csrf_token": token,
                "title": "Solar Cell",
                "document_type": "Patent",
                "keywords": "solar",
                "description": "High efficiency cell",
            },
        )
        doc = database.get_ip_documents_by_creator("gen1")[0]

        token = self._get_csrf(f"/ip-generator/upload/{doc.doc_id}")
        self.client.post(
            f"/ip-generator/upload/{doc.doc_id}",
            data={
                "csrf_token": token,
                "file": (io.BytesIO(b"blueprint-bytes"), "blueprint.txt"),
            },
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
                "message": "Ready for review",
            },
        )
        self.logout()

        # Registrar decrypts secret, marks message read, approves document
        token = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={"csrf_token": token, "username": "reg1", "password": "StrongPassword123!"},
        )
        secrets = database.get_shared_secrets_for_user("reg1")
        self.assertEqual(len(secrets), 1)
        resp = self.client.get(f"/decrypt-secret/{secrets[0].doc_id}")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["decrypted"], "Formula XYZ")

        msgs = database.get_messages_for_user("reg1")
        self.assertEqual(len(msgs), 1)
        token = self._get_csrf("/registrar/communications")
        resp = self.client.post(
            f"/messages/{msgs[0].doc_id}/read",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(database.get_messages_for_user("reg1")[0]["is_read"])

        token = self._get_csrf(f"/registrar/review/{doc.doc_id}")
        self.client.post(
            f"/registrar/review/{doc.doc_id}",
            data={"csrf_token": token, "action": "approve", "comments": "Looks good"},
        )
        approved_doc = database.get_ip_document_by_id(doc.doc_id)
        self.assertEqual(approved_doc["status"], "approved")
        self.assertTrue(approved_doc.get("approval_signature"))
        self.logout()

        # Owner 1 claims patent
        token = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={"csrf_token": token, "username": "owner1", "password": "StrongPassword123!"},
        )
        token = self._get_csrf("/owner")
        self.client.post(f"/owner/claim/{doc.doc_id}", data={"csrf_token": token})
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["owner_username"], "owner1")

        # Owner 1 downloads decrypted file
        dl_resp = self.client.get(f"/owner/download-decrypted/{file_rec.doc_id}")
        self.assertEqual(dl_resp.status_code, 200)
        self.assertEqual(dl_resp.data, b"blueprint-bytes")
        self.logout()

        # Owner 2 must NOT be able to hijack already-claimed patent
        token = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={"csrf_token": token, "username": "owner2", "password": "StrongPassword123!"},
        )
        token = self._get_csrf("/owner")
        resp = self.client.post(
            f"/owner/claim/{doc.doc_id}",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["owner_username"], "owner1")
        self.assertIn(b"already been claimed", resp.data.lower())
        self.logout()

        # Owner 1 transfers ownership to Owner 2 (and rejects invalid target)
        token = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={"csrf_token": token, "username": "owner1", "password": "StrongPassword123!"},
        )
        token = self._get_csrf(f"/owner/transfer/{doc.doc_id}")
        self.client.post(
            f"/owner/transfer/{doc.doc_id}",
            data={"csrf_token": token, "new_owner": "gen1", "reason": "Invalid role"},
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["owner_username"], "owner1")

        token = self._get_csrf(f"/owner/transfer/{doc.doc_id}")
        self.client.post(
            f"/owner/transfer/{doc.doc_id}",
            data={"csrf_token": token, "new_owner": "owner2", "reason": "Acquisition"},
        )
        self.assertEqual(database.get_ip_document_by_id(doc.doc_id)["owner_username"], "owner2")
        self.logout()

        # Registrar verifies ownership cryptographic chain
        token = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={"csrf_token": token, "username": "reg1", "password": "StrongPassword123!"},
        )
        verify_resp = self.client.get(f"/registrar/verify/{doc.doc_id}")
        self.assertEqual(verify_resp.status_code, 200)
        self.assertIn(b"Cryptographically Verified", verify_resp.data)

        # Missing file IDs fail gracefully without 500
        self.logout()
        token = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={"csrf_token": token, "username": "owner2", "password": "StrongPassword123!"},
        )
        missing_dl = self.client.get("/owner/download-decrypted/99999", follow_redirects=True)
        self.assertEqual(missing_dl.status_code, 200)
        self.assertIn(b"file not found", missing_dl.data.lower())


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


if __name__ == "__main__":
    unittest.main()
