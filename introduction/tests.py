from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import urlencode

from django.apps import apps
from django.conf import settings
from django.contrib.auth.models import User
from django.core import signing
from django.test import Client, TestCase, override_settings

from challenge.models import Lab, LabAccessGrant
from challenge.views import LAB_OWNER_LABEL, issue_lab_access_token, redeem_lab_access_token


def make_lab_access_token(user, host, client=None):
    client = client or Client()
    client.force_login(user)
    request = SimpleNamespace(user=user, session=client.session)
    return issue_lab_access_token(request, host)


def make_lab_auth_cookie(user, host):
    return redeem_lab_access_token(make_lab_access_token(user, host), host, user.pk)


@override_settings(LAB_DOMAIN="lvh.me")
class TraefikAuthVerifyTests(TestCase):
    url = "/auth/verify/"

    def setUp(self):
        Lab.objects.create(name="xss_lab", build_location="x", port=5000, is_custom=False)
        Lab.objects.create(name="sql_injection_lab", build_location="x", port=5001, is_custom=False)
        self.alice = User.objects.create_user("alice", password="pw")
        self.lookalike = User.objects.create_user("al.ice", password="pw")
        self.host = f"lab-u{self.alice.pk}-xss_lab.lvh.me"
        self.container = MagicMock()
        self.container.labels = {LAB_OWNER_LABEL: str(self.alice.pk)}
        patcher = patch("introduction.views.get_docker_client")
        self.get_client = patcher.start()
        self.addCleanup(patcher.stop)
        self.get_client.return_value.containers.get.return_value = self.container

    def verify(self, host, uri="/", cookie=None):
        if cookie:
            self.client.cookies["pygoat_lab_auth"] = cookie
        return self.client.get(self.url, HTTP_X_FORWARDED_HOST=host, HTTP_X_FORWARDED_URI=uri)

    def exchange(self, user, host=None):
        host = host or self.host
        token = make_lab_access_token(user, host)
        return self.verify(host, "/lab1?" + urlencode({"q": "x", "pygoat_lab_token": token}))

    def test_token_is_exchanged_for_host_only_cookie(self):
        resp = self.exchange(self.alice)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], f"http://{self.host}/lab1?q=x")
        cookie = resp.cookies["pygoat_lab_auth"]
        self.assertEqual(cookie["domain"], "")
        self.assertTrue(cookie["httponly"])
        self.get_client.return_value.containers.get.assert_called_with(f"lab-u{self.alice.pk}-xss_lab")

    def test_cookie_grants_access(self):
        cookie = self.exchange(self.alice).cookies["pygoat_lab_auth"].value
        resp = self.verify("LAB-U%d-XSS_lab.lvh.me:80" % self.alice.pk, cookie=cookie)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["X-Forwarded-User"], str(self.alice.pk))

    def test_main_app_session_alone_is_not_enough(self):
        self.client.force_login(self.alice)
        self.assertEqual(self.verify(self.host).status_code, 401)

    def test_anonymous_is_rejected(self):
        self.assertEqual(self.verify(self.host).status_code, 401)

    def test_cookie_for_other_lab_host_is_rejected(self):
        cookie = make_lab_auth_cookie(self.alice, f"lab-u{self.alice.pk}-sql_injection_lab.lvh.me")
        self.assertEqual(self.verify(self.host, cookie=cookie).status_code, 403)

    def test_token_for_other_user_is_rejected(self):
        resp = self.exchange(self.lookalike, host=self.host)
        self.assertEqual(resp.status_code, 403)
        self.assertNotIn("pygoat_lab_auth", resp.cookies)

    def test_container_with_other_owner_label_is_rejected(self):
        self.container.labels = {LAB_OWNER_LABEL: str(self.lookalike.pk)}
        self.assertEqual(self.exchange(self.alice).status_code, 403)

    def test_forged_token_is_rejected(self):
        resp = self.verify(self.host, "/?pygoat_lab_token=" + "x" * 40)
        self.assertEqual(resp.status_code, 403)

    def test_token_redirect_stays_on_lab_host(self):
        token = make_lab_access_token(self.alice, self.host)
        resp = self.verify(self.host, "//evil.com/x?pygoat_lab_token=" + token)
        self.assertEqual(resp["Location"], f"http://{self.host}/x")

    def test_username_style_host_is_forbidden(self):
        cookie = make_lab_auth_cookie(self.alice, "lab-alice-xss_lab.lvh.me")
        self.assertEqual(self.verify("lab-alice-xss_lab.lvh.me", cookie=cookie).status_code, 403)

    def test_unknown_lab_is_forbidden(self):
        host = f"lab-u{self.alice.pk}-not_a_lab.lvh.me"
        cookie = make_lab_auth_cookie(self.alice, host)
        self.assertEqual(self.verify(host, cookie=cookie).status_code, 403)

    def test_access_token_is_single_use(self):
        token = make_lab_access_token(self.alice, self.host)
        uri = "/?pygoat_lab_token=" + token
        self.assertEqual(self.verify(self.host, uri).status_code, 302)
        self.client.cookies.clear()
        self.assertEqual(self.verify(self.host, uri).status_code, 403)

    def test_cookie_signed_with_secret_key_is_rejected(self):
        forged = signing.dumps({"h": self.host, "u": self.alice.pk}, salt="pygoat.lab-auth-cookie")
        self.assertEqual(self.verify(self.host, cookie=forged).status_code, 403)

    def test_grants_store_only_token_hashes(self):
        cookie = make_lab_auth_cookie(self.alice, self.host)
        self.assertFalse(LabAccessGrant.objects.filter(token_hash=cookie).exists())

    def test_logout_revokes_lab_cookie(self):
        main = Client()
        token = make_lab_access_token(self.alice, self.host, client=main)
        cookie = redeem_lab_access_token(token, self.host, self.alice.pk)
        self.assertEqual(self.verify(self.host, cookie=cookie).status_code, 200)
        main.post("/logout/")
        self.assertEqual(self.verify(self.host, cookie=cookie).status_code, 403)

    def test_deactivated_user_loses_lab_access(self):
        cookie = make_lab_auth_cookie(self.alice, self.host)
        User.objects.filter(pk=self.alice.pk).update(is_active=False)
        self.assertEqual(self.verify(self.host, cookie=cookie).status_code, 403)

    def test_password_change_revokes_lab_cookie(self):
        cookie = make_lab_auth_cookie(self.alice, self.host)
        self.alice.set_password("new-pw")
        self.alice.save()
        self.assertEqual(self.verify(self.host, cookie=cookie).status_code, 403)

    def test_foreign_domain_is_rejected(self):
        self.assertEqual(self.verify(f"lab-u{self.alice.pk}-xss_lab.evil.com").status_code, 400)

    def test_missing_forwarded_host_is_rejected(self):
        self.assertEqual(self.client.get(self.url).status_code, 400)


class SharedCookieScopeTests(TestCase):
    def test_main_app_cookies_are_host_only(self):
        self.assertIsNone(settings.SESSION_COOKIE_DOMAIN)
        self.assertIsNone(settings.CSRF_COOKIE_DOMAIN)

    @patch("challenge.views.get_docker_client", return_value=None)
    def test_lab_origin_cannot_post_to_main_app(self, _client):
        client = Client(enforce_csrf_checks=True)
        client.force_login(User.objects.create_user("u", password="pw"))
        token = "a" * 32
        client.cookies["csrftoken"] = token

        def post(origin):
            return client.post(
                "/challenge/stop-labs/", {"csrfmiddlewaretoken": token},
                HTTP_ORIGIN=origin, HTTP_HOST="lvh.me",
            )

        self.assertEqual(post("http://lab-u1-xss_lab.lvh.me").status_code, 403)
        self.assertNotEqual(post("http://lvh.me").status_code, 403)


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
