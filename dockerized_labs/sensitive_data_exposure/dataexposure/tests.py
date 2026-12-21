import os
import tempfile

from cryptography.fernet import Fernet, InvalidToken
from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase
from django.urls import reverse

from .models import (
    UserData,
    _load_or_create_key_file,
    decrypt_value,
    hash_api_key,
)
from .views import create_user_data

CARD = "4111111111111111"
SSN = "123456789"


class SensitiveDataProtectionTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("alice", password="pw-alice-123")
        self.user_data, self.raw_key = create_user_data(self.user)
        self.client.force_login(self.user)

    def raw_row(self):
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT credit_card, ssn, api_key FROM dataexposure_userdata WHERE id = %s",
                [self.user_data.id],
            )
            return cursor.fetchone()

    def test_values_are_protected_at_rest(self):
        card, ssn, api_key = self.raw_row()
        self.assertNotIn(CARD, card)
        self.assertNotIn(SSN, ssn)
        self.assertEqual(api_key, hash_api_key(self.raw_key))
        reloaded = UserData.objects.get(pk=self.user_data.pk)
        self.assertEqual(reloaded.credit_card, CARD)
        self.assertTrue(reloaded.check_api_key(self.raw_key))

    def assert_no_sensitive_values(self, body):
        self.assertNotIn(CARD, body)
        self.assertNotIn(SSN, body)
        self.assertNotIn(self.raw_key, body)
        self.assertNotIn(self.user_data.api_key, body)

    def test_api_returns_masked_values_only(self):
        response = self.client.get(reverse("api_data"))
        self.assertEqual(
            response.json(),
            {
                "username": "alice",
                "credit_card": "**** **** **** 1111",
                "ssn": "***-**-6789",
            },
        )
        self.assert_no_sensitive_values(response.content.decode())

    def test_profile_page_does_not_leak_values(self):
        response = self.client.get(reverse("profile"))
        body = response.content.decode()
        self.assertContains(response, "**** **** **** 1111")
        self.assert_no_sensitive_values(body)
        self.assertNotIn("localStorage.setItem", body)

    def test_all_users_endpoint_returns_masked_values(self):
        response = self.client.get(reverse("all_users_data"))
        self.assert_no_sensitive_values(response.content.decode())

    def test_registration_shows_api_key_once(self):
        response = self.client.post(
            reverse("register"),
            {"username": "bob", "password1": "Pw-bob-12345!", "password2": "Pw-bob-12345!"},
            follow=True,
        )
        bob_data = UserData.objects.get(user__username="bob")
        shown = [str(m) for m in response.context["messages"] if "API key" in str(m)]
        self.assertEqual(len(shown), 1)
        raw_key = shown[0].split("Your API key is ")[1].split(".")[0]
        self.assertTrue(bob_data.check_api_key(raw_key))

    def test_login_form_after_registration_posts_to_login(self):
        response = self.client.post(
            reverse("register"),
            {"username": "dave", "password1": "Pw-dave-1234!", "password2": "Pw-dave-1234!"},
        )
        self.assertContains(response, f'action="{reverse("login")}"')
        response = self.client.post(
            reverse("login"), {"username": "dave", "password": "Pw-dave-1234!"}
        )
        self.assertEqual(int(self.client.session["_auth_user_id"]), response.wsgi_request.user.pk)

    def test_registration_key_is_not_stored_in_cookies(self):
        response = self.client.post(
            reverse("register"),
            {"username": "carol", "password1": "Pw-carol-123!", "password2": "Pw-carol-123!"},
        )
        self.assertNotIn("messages", response.cookies)
        self.assertNotIn("_messages", self.client.session)

    def test_ciphertext_from_another_key_is_rejected(self):
        foreign = Fernet(Fernet.generate_key()).encrypt(CARD.encode()).decode()
        with self.assertRaises(InvalidToken):
            decrypt_value(foreign)


class KeyFileTests(TestCase):
    def test_key_file_is_generated_once_with_private_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "field.key")
            key = _load_or_create_key_file(path)
            Fernet(key)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(_load_or_create_key_file(path), key)
