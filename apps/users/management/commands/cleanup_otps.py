from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from apps.users.models import OTP


class Command(BaseCommand):
    help = "Delete OTP records older than the retention period."

    def add_arguments(self, parser):
        parser.add_argument(
            "--days",
            type=int,
            default=30,
            help="Retention period in days (default: 30).",
        )

    def handle(self, *args, **options):
        days = options["days"]

        if days < 1:
            self.stderr.write("Retention days must be at least 1.")
            return

        cutoff = timezone.now() - timedelta(days=days)

        deleted_count, _ = OTP.objects.filter(
            created_at__lt=cutoff
        ).delete()

        self.stdout.write(
            self.style.SUCCESS(
                f"Deleted {deleted_count} old OTP records."
            )
        )