from django.db import migrations, models

import dataexposure.models


def protect_existing_rows(apps, schema_editor):
    # Raw SQL: rows still hold plaintext, which the encrypted field cannot load.
    UserData = apps.get_model("dataexposure", "UserData")
    quote = schema_editor.connection.ops.quote_name
    table = quote(UserData._meta.db_table)
    with schema_editor.connection.cursor() as cursor:
        cursor.execute(f"SELECT id, credit_card, ssn, api_key FROM {table}")
        rows = cursor.fetchall()
        for row_id, credit_card, ssn, api_key in rows:
            cursor.execute(
                f"UPDATE {table} SET credit_card = %s, ssn = %s, api_key = %s "
                "WHERE id = %s",
                [
                    dataexposure.models.encrypt_value(credit_card or ""),
                    dataexposure.models.encrypt_value(ssn or ""),
                    dataexposure.models.hash_api_key(api_key or ""),
                    row_id,
                ],
            )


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
        # No reverse: hashed API keys cannot be restored, so rolling back
        # requires a pre-migration database backup.
        migrations.RunPython(protect_existing_rows),
    ]
