import re

from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from .models import UserData


class AllUsersDataViewTests(TestCase):
    def setUp(self):
        self.url = reverse("all_users_data")
        self.user = User.objects.create_user(username="alice", password="pw-alice-123")
        UserData.objects.create(
            user=self.user,
            credit_card="4111111111111111",
            ssn="123456789",
            api_key="abcdefghijklmnop",
        )
        self.staff = User.objects.create_user(
            username="admin", password="pw-admin-123", is_staff=True
        )

    def test_anonymous_request_is_rejected(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("login"), response["Location"])
        self.assertNotIn(b"4111111111111111", response.content)

    def test_non_staff_user_gets_403(self):
        self.client.login(username="alice", password="pw-alice-123")
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b"4111111111111111", response.content)

    def test_staff_user_gets_masked_data_only(self):
        self.client.login(username="admin", password="pw-admin-123")
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(re.search(rb"\d{16}", response.content))
        self.assertNotIn(b"123456789", response.content)
        self.assertNotIn(b"abcdefghijklmnop", response.content)
        users = response.json()["users"]
        self.assertEqual(
            users,
            [
                {
                    "username": "alice",
                    "credit_card": "************1111",
                    "ssn": "*****6789",
                }
            ],
        )
