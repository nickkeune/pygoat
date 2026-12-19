import time
from unittest.mock import patch

from django.apps import apps
from django.contrib.auth.models import User
from django.conf import settings
from django.test import Client, TestCase, override_settings

from challenge.lab_auth import (
    LAB_COOKIE_NAME,
    LAB_TOKEN_MAX_AGE,
    LAB_TOKEN_PARAM,
    make_lab_cookie,
    make_launch_token,
)
from challenge.models import Lab


@override_settings(LAB_DOMAIN="lvh.me")
class TraefikAuthVerifyTests(TestCase):
    url = "/auth/verify/"

    def setUp(self):
        Lab.objects.create(name="xss_lab", build_location="x", port=5000, is_custom=False)
        Lab.objects.create(name="sql_injection_lab", build_location="x", port=5001, is_custom=False)
        self.alice = User.objects.create_user("alice", password="pw")
        self.lookalike = User.objects.create_user("al.ice", password="pw")

    def host(self, user, lab="xss_lab"):
        return f"lab-u{user.pk}-{lab}.lvh.me"

    def verify(self, host, uri="/", cookie=None, **headers):
        if cookie is not None:
            self.client.cookies[LAB_COOKIE_NAME] = cookie
        return self.client.get(self.url, HTTP_X_FORWARDED_HOST=host, HTTP_X_FORWARDED_URI=uri, **headers)

    def launch(self, user, host, uri="/"):
        token = make_launch_token(user, host)
        sep = "&" if "?" in uri else "?"
        return self.verify(host, f"{uri}{sep}{LAB_TOKEN_PARAM}={token}")

    def test_launch_token_sets_host_only_lab_cookie_and_strips_token(self):
        host = self.host(self.alice)
        resp = self.launch(self.alice, host, "/lab1?q=1")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], f"http://{host}/lab1?q=1")
        cookie = resp.cookies[LAB_COOKIE_NAME]
        self.assertEqual(cookie["domain"], "")
        self.assertTrue(cookie["httponly"])

    def test_owner_with_lab_cookie_is_allowed(self):
        host = self.host(self.alice)
        resp = self.verify(host, cookie=make_lab_cookie(self.alice, host))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["X-Forwarded-User"], "alice")

    def test_host_with_port_and_mixed_case_is_allowed(self):
        host = self.host(self.alice)
        resp = self.verify(host.upper() + ":80", cookie=make_lab_cookie(self.alice, host))
        self.assertEqual(resp.status_code, 200)

    def test_main_app_session_is_not_accepted(self):
        self.client.force_login(self.alice)
        self.assertEqual(self.verify(self.host(self.alice)).status_code, 401)

    def test_missing_credential_is_rejected(self):
        self.assertEqual(self.verify(self.host(self.alice)).status_code, 401)

    def test_lookalike_username_cannot_reach_other_users_lab(self):
        host = self.host(self.alice)
        self.assertEqual(self.launch(self.lookalike, host).status_code, 403)
        resp = self.verify(host, cookie=make_lab_cookie(self.lookalike, host))
        self.assertEqual(resp.status_code, 403)

    def test_cookie_for_one_lab_is_not_valid_for_another(self):
        cookie = make_lab_cookie(self.alice, self.host(self.alice, "sql_injection_lab"))
        self.assertEqual(self.verify(self.host(self.alice), cookie=cookie).status_code, 401)

    def test_launch_token_is_not_a_lab_cookie(self):
        host = self.host(self.alice)
        resp = self.verify(host, cookie=make_launch_token(self.alice, host))
        self.assertEqual(resp.status_code, 401)

    def test_tampered_or_expired_token_is_rejected(self):
        host = self.host(self.alice)
        self.assertEqual(self.verify(host, f"/?{LAB_TOKEN_PARAM}=bogus").status_code, 403)
        token = make_launch_token(self.alice, host)
        with patch("django.core.signing.time.time", return_value=time.time() + LAB_TOKEN_MAX_AGE + 5):
            resp = self.verify(host, f"/?{LAB_TOKEN_PARAM}={token}")
        self.assertEqual(resp.status_code, 403)

    def test_password_change_invalidates_lab_cookie(self):
        host = self.host(self.alice)
        cookie = make_lab_cookie(self.alice, host)
        self.alice.set_password("new-pw")
        self.alice.save()
        self.assertEqual(self.verify(host, cookie=cookie).status_code, 401)

    def test_protocol_relative_path_is_not_an_open_redirect(self):
        host = self.host(self.alice)
        resp = self.launch(self.alice, host, "//evil.com/")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], f"http://{host}/")

    def test_legacy_username_host_is_forbidden(self):
        self.assertEqual(self.verify("lab-alice-xss_lab.lvh.me").status_code, 403)

    def test_unknown_lab_is_forbidden(self):
        host = self.host(self.alice, "not_a_lab")
        self.assertEqual(self.verify(host, cookie=make_lab_cookie(self.alice, host)).status_code, 403)

    def test_foreign_domain_is_rejected(self):
        self.assertEqual(self.verify(f"lab-u{self.alice.pk}-xss_lab.evil.com").status_code, 400)

    def test_missing_forwarded_host_is_rejected(self):
        self.assertEqual(self.client.get(self.url).status_code, 400)


class MainAppCookieScopeTests(TestCase):
    def test_session_and_csrf_cookies_are_host_only(self):
        self.assertIsNone(settings.SESSION_COOKIE_DOMAIN)
        self.assertIsNone(settings.CSRF_COOKIE_DOMAIN)

    def test_lab_subdomains_are_not_trusted_csrf_origins(self):
        self.assertFalse(any("*" in origin for origin in settings.CSRF_TRUSTED_ORIGINS))
        client = Client(enforce_csrf_checks=True)
        client.get("/register")
        token = client.cookies["csrftoken"].value
        resp = client.post(
            "/register",
            {"csrfmiddlewaretoken": token, "username": "x"},
            HTTP_HOST="lvh.me",
            HTTP_ORIGIN="http://lab-u1-xss_lab.lvh.me",
        )
        self.assertEqual(resp.status_code, 403)


class RegistrationAndRobotsTests(TestCase):
    def test_register_creates_and_logs_in_user(self):
        resp = self.client.post("/register", {
            "username": "newbie", "email": "n@example.com",
            "password1": "Sup3r-Secret-pw!", "password2": "Sup3r-Secret-pw!",
        })
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(User.objects.filter(username="newbie").exists())
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_robots_redirects_anonymous_instead_of_500(self):
        self.assertEqual(self.client.get("/robots.txt").status_code, 302)

    def test_robots_served_to_logged_in_user(self):
        self.client.force_login(User.objects.create_user("u", password="pw"))
        resp = self.client.get("/robots.txt")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "text/plain")


class LegacyIntegratedLabCleanupTests(TestCase):
    def test_removed_csrf_model_is_not_registered(self):
        model_names = {model.__name__ for model in apps.get_models()}
        self.assertNotIn("CSRF_user_tbl", model_names)
