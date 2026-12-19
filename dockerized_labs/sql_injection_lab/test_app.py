import os
import sqlite3
import tempfile
import unittest

import app as lab_app


class LabLoginTests(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.remove(self.db_path)
        lab_app.app.config["DATABASE"] = self.db_path
        lab_app.app.config["TESTING"] = True
        lab_app.init_db()
        self.client = lab_app.app.test_client()

    def tearDown(self):
        os.remove(self.db_path)

    def post(self, username, password):
        return self.client.post("/lab", data={"username": username, "password": password})

    def test_comment_injection_rejected(self):
        resp = self.post("admin' --", "anything")
        body = resp.get_data(as_text=True)
        self.assertIn("Invalid username or password", body)
        self.assertNotIn("Logged in as", body)
        self.assertNotIn("SELECT", body)

    def test_tautology_and_union_injection_rejected(self):
        for username, password in [
            ("' OR '1'='1", "' OR '1'='1"),
            ("x' UNION SELECT password, password FROM users --", "x"),
        ]:
            body = self.post(username, password).get_data(as_text=True)
            self.assertIn("Invalid username or password", body)
            self.assertNotIn("Logged in as", body)
            self.assertNotIn("pbkdf2", body)

    def test_valid_login(self):
        body = self.post("admin", lab_app.ADMIN_PASSWORD).get_data(as_text=True)
        self.assertIn("Logged in as", body)

    def test_wrong_password(self):
        body = self.post("admin", "wrong").get_data(as_text=True)
        self.assertIn("Invalid username or password", body)

    def test_passwords_stored_hashed(self):
        conn = sqlite3.connect(self.db_path)
        stored = conn.execute("SELECT password FROM users WHERE username='admin'").fetchone()[0]
        conn.close()
        self.assertTrue(stored.startswith(lab_app.HASH_PREFIX))

    def test_legacy_plaintext_password_upgraded(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO users VALUES ('bob', 'hunter2')")
        conn.commit()
        conn.close()
        lab_app.init_db()
        body = self.post("bob", "hunter2").get_data(as_text=True)
        self.assertIn("Logged in as", body)


if __name__ == "__main__":
    unittest.main()
