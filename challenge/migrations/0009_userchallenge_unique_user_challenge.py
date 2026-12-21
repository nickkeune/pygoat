from django.db import migrations, models


def dedupe_user_challenges(apps, schema_editor):
    UserChallenge = apps.get_model("challenge", "UserChallenge")
    seen = {}
    for row in UserChallenge.objects.order_by("user_id", "challenge_id", "-updated_at", "-id"):
        key = (row.user_id, row.challenge_id)
        keep = seen.get(key)
        if keep is None:
            seen[key] = row
            continue
        changed = False
        if row.is_solved and not keep.is_solved:
            keep.is_solved = True
            changed = True
        if row.no_of_attempt > keep.no_of_attempt:
            keep.no_of_attempt = row.no_of_attempt
            changed = True
        if changed:
            keep.save(update_fields=["is_solved", "no_of_attempt"])
        row.delete()


class Migration(migrations.Migration):

    dependencies = [
        ("challenge", "0008_challenge_difficulty_lab_difficulty"),
    ]

    operations = [
        migrations.RunPython(dedupe_user_challenges, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name="userchallenge",
            constraint=models.UniqueConstraint(fields=("user", "challenge"), name="unique_user_challenge"),
        ),
    ]
