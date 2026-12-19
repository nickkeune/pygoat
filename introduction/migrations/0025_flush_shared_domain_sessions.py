from django.db import migrations


def flush_sessions(apps, schema_editor):
    # Sessions issued while SESSION_COOKIE_DOMAIN was ".lvh.me" live in
    # domain-wide cookies that browsers keep sending to lab subdomains.
    # Invalidate them so a leaked value can no longer be replayed.
    Session = apps.get_model("sessions", "Session")
    Session.objects.all().delete()


class Migration(migrations.Migration):

    dependencies = [
        ("introduction", "0024_delete_csrf_user_tbl"),
        ("sessions", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(flush_sessions, migrations.RunPython.noop),
    ]
