import unittest
from unittest import mock

import app as lab


class Lab1OtpTests(unittest.TestCase):
    def setUp(self):
        lab.app.config["TESTING"] = True
        lab.otp_challenges.clear()
        self.client = lab.app.test_client()
        self.issued = []
        patcher = mock.patch.object(
            lab, "deliver_otp", side_effect=lambda email, otp: self.issued.append(otp)
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def request_code(self, email="admin@pygoat.com"):
        resp = self.client.post("/lab1", data={"email": email})
        self.assertEqual(resp.status_code, 200)
        return self.issued[-1]

    def assert_logged_in(self, resp, logged_in=True):
        body = resp.get_data(as_text=True)
        self.assertEqual("Login Successful" in body, logged_in)

    def test_code_not_in_response_and_six_digits(self):
        resp = self.client.post("/lab1", data={"email": "user@example.com"})
        otp = self.issued[-1]
        self.assertEqual(len(otp), 6)
        self.assertTrue(otp.isdigit())
        self.assertNotIn(otp, resp.get_data(as_text=True))

    def test_missing_otp_without_pending_login_fails(self):
        self.client.set_cookie("email", "admin@pygoat.com")
        self.assert_logged_in(self.client.post("/lab1/verify", data={}), False)

    def test_missing_or_empty_otp_with_pending_login_fails(self):
        self.request_code()
        self.assert_logged_in(self.client.post("/lab1/verify", data={}), False)
        self.assert_logged_in(self.client.post("/lab1/verify", data={"otp": ""}), False)

    def test_email_cookie_is_ignored(self):
        otp = self.request_code("user@example.com")
        self.client.set_cookie("email", "admin@pygoat.com")
        resp = self.client.post("/lab1/verify", data={"otp": otp})
        self.assert_logged_in(resp)
        self.assertNotIn("Congratulations", resp.get_data(as_text=True))

    def test_correct_code_logs_in_once(self):
        otp = self.request_code()
        resp = self.client.post("/lab1/verify", data={"otp": otp})
        self.assertIn("Congratulations", resp.get_data(as_text=True))
        self.assert_logged_in(self.client.post("/lab1/verify", data={"otp": otp}), False)

    def test_code_locked_after_max_attempts(self):
        otp = self.request_code()
        wrong = f"{(int(otp) + 1) % 10 ** 6:06d}"
        for _ in range(lab.OTP_MAX_ATTEMPTS + 1):
            self.assert_logged_in(self.client.post("/lab1/verify", data={"otp": wrong}), False)
        self.assert_logged_in(self.client.post("/lab1/verify", data={"otp": otp}), False)

    def test_reissue_does_not_reset_attempts(self):
        otp = self.request_code()
        wrong = f"{(int(otp) + 1) % 10 ** 6:06d}"
        for _ in range(lab.OTP_MAX_ATTEMPTS - 1):
            self.client.post("/lab1/verify", data={"otp": wrong})
        otp = self.request_code()
        wrong = f"{(int(otp) + 1) % 10 ** 6:06d}"
        self.client.post("/lab1/verify", data={"otp": wrong})
        self.assert_logged_in(self.client.post("/lab1/verify", data={"otp": otp}), False)

    def test_new_session_cannot_reissue_locked_email(self):
        otp = self.request_code()
        wrong = f"{(int(otp) + 1) % 10 ** 6:06d}"
        for _ in range(lab.OTP_MAX_ATTEMPTS):
            self.client.post("/lab1/verify", data={"otp": wrong})
        self.client = lab.app.test_client()
        issued = len(self.issued)
        resp = self.client.post("/lab1", data={"email": "ADMIN@pygoat.com"})
        self.assertIn("Too many failed attempts", resp.get_data(as_text=True))
        self.assertEqual(len(self.issued), issued)

    def test_reissue_invalidates_other_sessions(self):
        self.request_code()
        other = lab.app.test_client()
        other.post("/lab1", data={"email": "admin@pygoat.com"})
        otp = self.issued[-1]
        self.assert_logged_in(self.client.post("/lab1/verify", data={"otp": otp}), False)
        self.assert_logged_in(other.post("/lab1/verify", data={"otp": otp}))

    def test_pending_challenges_are_capped(self):
        with mock.patch.object(lab, "OTP_MAX_PENDING", 2):
            self.request_code("a@example.com")
            self.request_code("b@example.com")
            issued = len(self.issued)
            resp = self.client.post("/lab1", data={"email": "c@example.com"})
        self.assertIn("Too many pending logins", resp.get_data(as_text=True))
        self.assertEqual(len(self.issued), issued)

    def test_expired_code_rejected(self):
        otp = self.request_code()
        with mock.patch.object(lab.time, "time", return_value=lab.time.time() + lab.OTP_TTL_SECONDS + 1):
            resp = self.client.post("/lab1/verify", data={"otp": otp})
        self.assert_logged_in(resp, False)


class DeliverOtpTests(unittest.TestCase):
    def test_code_logged_only_when_enabled(self):
        for value, expected in (("1", True), ("", False)):
            with mock.patch.dict(lab.os.environ, {"OTP_LOG_DELIVERY": value}), \
                    self.assertLogs(lab.app.logger, "WARNING") as logs:
                lab.deliver_otp("user@example.com", "123456")
            self.assertEqual(any("123456" in line for line in logs.output), expected)

    def test_email_newlines_cannot_forge_log_lines(self):
        forged = "x@example.com\nOne-time code for admin@pygoat.com: 000000"
        with mock.patch.dict(lab.os.environ, {"OTP_LOG_DELIVERY": "1"}), \
                self.assertLogs(lab.app.logger, "WARNING") as logs:
            lab.deliver_otp(forged, "123456")
        self.assertNotIn("\n", logs.output[0])


if __name__ == "__main__":
    unittest.main()
