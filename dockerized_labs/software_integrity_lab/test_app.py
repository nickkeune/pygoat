import base64
import os
import pickle
import tempfile
import unittest

from app import app


class _Exploit:
    def __init__(self, path):
        self.path = path

    def __reduce__(self):
        return (open, (self.path, "w"))


class Lab1DeserializationTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_pickle_token_cookie_is_not_deserialized(self):
        marker = os.path.join(tempfile.mkdtemp(), "pwned")
        payload = base64.b64encode(pickle.dumps(_Exploit(marker))).decode()
        self.client.set_cookie("localhost", "token", payload)

        response = self.client.get("/lab1")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Only Admins can see this page", response.data)
        self.assertNotIn(b"Welcome Admin", response.data)
        self.assertFalse(os.path.exists(marker))

    def test_forged_session_cookie_is_rejected(self):
        self.client.get("/lab1")
        forged = base64.urlsafe_b64encode(b'{"admin":1}').decode().rstrip("=")
        self.client.set_cookie(
            "localhost", app.config["SESSION_COOKIE_NAME"], forged + ".AAAA.BBBB"
        )

        response = self.client.get("/lab1")

        self.assertNotIn(b"Welcome Admin", response.data)

    def test_server_side_admin_session_shows_admin_page(self):
        with self.client.session_transaction() as sess:
            sess["admin"] = 1

        response = self.client.get("/lab1")

        self.assertIn(b"Welcome Admin", response.data)

    def test_secret_key_is_not_hardcoded(self):
        self.assertNotEqual(app.config["SECRET_KEY"], "your-secret-key-here")
        self.assertGreaterEqual(len(app.config["SECRET_KEY"]), 32)


if __name__ == "__main__":
    unittest.main()
