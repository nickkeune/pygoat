from django.db import migrations, models


class Migration(migrations.Migration):
    # Separate from the data migration in 0009: PostgreSQL refuses ALTER TABLE
    # while that migration's deferred foreign-key checks are still pending.

    dependencies = [
        ("challenge", "0009_dedupe_userchallenge"),
    ]

    operations = [
        migrations.AddConstraint(
            model_name="userchallenge",
            constraint=models.UniqueConstraint(fields=("user", "challenge"), name="unique_user_challenge"),
        ),
    ]
