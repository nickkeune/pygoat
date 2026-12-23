from django.db import migrations


def delete_sessions(apps, schema_editor):
    # Session cookies used to be scoped to every lab subdomain, where lab code
    # could read them. Log everyone out once so captured sessions stop working.
    Session = apps.get_model("sessions", "Session")
    Session.objects.all().delete()


class Migration(migrations.Migration):

    dependencies = [
        ("introduction", "0024_delete_csrf_user_tbl"),
        ("sessions", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(delete_sessions, migrations.RunPython.noop),
    ]
