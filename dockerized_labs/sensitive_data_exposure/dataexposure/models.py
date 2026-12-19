import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.contrib.auth.models import User
from django.db import models


def _fernet():
    key = getattr(settings, "FIELD_ENCRYPTION_KEY", None)
    if not key:
        digest = hashlib.sha256(settings.SECRET_KEY.encode()).digest()
        key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def encrypt_value(value):
    return _fernet().encrypt(value.encode()).decode()


def decrypt_value(value):
    try:
        return _fernet().decrypt(value.encode()).decode()
    except InvalidToken:
        return value


def hash_api_key(raw_key):
    return hashlib.sha256(raw_key.encode()).hexdigest()


def mask_last4(value):
    return value[-4:] if value else ""


class EncryptedCharField(models.TextField):
    """Stores the value Fernet-encrypted at rest and decrypts it on load."""

    def from_db_value(self, value, expression, connection):
        if value is None:
            return value
        return decrypt_value(value)

    def get_prep_value(self, value):
        value = super().get_prep_value(value)
        if value is None:
            return value
        return encrypt_value(value)


class UserData(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    credit_card = EncryptedCharField()
    ssn = EncryptedCharField()
    api_key = models.CharField(max_length=64)  # SHA-256 hex digest of the issued key

    def __str__(self):
        return f"Data for {self.user.username}"

    @property
    def masked_credit_card(self):
        return f"**** **** **** {mask_last4(self.credit_card)}"

    @property
    def masked_ssn(self):
        return f"***-**-{mask_last4(self.ssn)}"

    def set_api_key(self, raw_key):
        self.api_key = hash_api_key(raw_key)

    def check_api_key(self, raw_key):
        return hmac.compare_digest(self.api_key, hash_api_key(raw_key))

    # IMPORTANT: If u see OperationalError about missing tables,
    # run these commands manually:
    #   python manage.py makemigrations dataexposure
    #   python manage.py migrate
