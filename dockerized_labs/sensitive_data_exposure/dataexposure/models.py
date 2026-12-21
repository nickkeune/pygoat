import functools
import hashlib
import hmac
import os

from cryptography.fernet import Fernet
from django.conf import settings
from django.contrib.auth.models import User
from django.db import models


def _load_or_create_key_file(path):
    try:
        with open(path, "rb") as key_file:
            return key_file.read().strip()
    except FileNotFoundError:
        key = Fernet.generate_key()
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return _load_or_create_key_file(path)
        with os.fdopen(fd, "wb") as key_file:
            key_file.write(key)
        return key


@functools.lru_cache(maxsize=None)
def _fernet():
    key = settings.FIELD_ENCRYPTION_KEY or _load_or_create_key_file(
        settings.FIELD_ENCRYPTION_KEY_FILE
    )
    return Fernet(key)


def encrypt_value(value):
    return _fernet().encrypt(value.encode()).decode()


def decrypt_value(value):
    return _fernet().decrypt(value.encode()).decode()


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
