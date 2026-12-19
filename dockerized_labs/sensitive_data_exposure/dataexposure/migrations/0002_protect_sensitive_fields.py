import re

from django.db import migrations, models

import dataexposure.models

SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def protect_existing_rows(apps, schema_editor):
    UserData = apps.get_model("dataexposure", "UserData")
    for row in UserData.objects.all():
        # Legacy plaintext values load as-is and are encrypted by the field on save.
        if not SHA256_HEX.match(row.api_key or ""):
            row.api_key = dataexposure.models.hash_api_key(row.api_key or "")
        row.save(update_fields=["credit_card", "ssn", "api_key"])


class Migration(migrations.Migration):

    dependencies = [
        ("dataexposure", "0001_initial"),
    ]

    operations = [
        migrations.AlterField(
            model_name="userdata",
            name="credit_card",
            field=dataexposure.models.EncryptedCharField(),
        ),
        migrations.AlterField(
            model_name="userdata",
            name="ssn",
            field=dataexposure.models.EncryptedCharField(),
        ),
        migrations.AlterField(
            model_name="userdata",
            name="api_key",
            field=models.CharField(max_length=64),
        ),
        migrations.RunPython(protect_existing_rows, migrations.RunPython.noop),
    ]
