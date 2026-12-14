from django.test import TestCase
from django.contrib.auth import get_user_model
from django.core.management import call_command

from apps.users.models import OTP

from datetime import timedelta
from django.utils import timezone

from io import StringIO

User = get_user_model()


class OTPCleanupCommandTests(TestCase):

    def setUp(self):
        self.user = User.objects.create_user(
            phone_number="+989121234567",
            password="TestPassword123!",
        )

    def test_cleanup_deletes_old_otps(self):
        old_otp = OTP.objects.create(
            user=self.user,
            code_hash="old_hash",
            purpose=OTP.Purpose.LOGIN,
            expires_at=timezone.now() - timedelta(days=31),
        )
        OTP.objects.filter(pk=old_otp.pk).update(
            created_at=timezone.now() - timedelta(days=31)
        )
        recent_otp = OTP.objects.create(
            user=self.user,
            code_hash="recent_hash",
            purpose=OTP.Purpose.LOGIN,
            expires_at=timezone.now() + timedelta(minutes=5),
        )

        output = StringIO()

        call_command(
            "cleanup_otps",
            stdout=output,
        )

        self.assertFalse(
            OTP.objects.filter(pk=old_otp.pk).exists()
        )

        self.assertTrue(
            OTP.objects.filter(pk=recent_otp.pk).exists()
        )

        self.assertIn("Deleted 1 old OTP records.", output.getvalue())
        
    def test_cleanup_rejects_invalid_days(self):
        old_otp = OTP.objects.create(
            user=self.user,
            code_hash="old_hash",
            purpose=OTP.Purpose.LOGIN,
            expires_at=timezone.now(),
        )

        OTP.objects.filter(pk=old_otp.pk).update(
            created_at=timezone.now() - timedelta(days=31)
        )

        output = StringIO()

        call_command("cleanup_otps", "--days", "0", stderr=output)

        self.assertTrue(
            OTP.objects.filter(pk=old_otp.pk).exists()
        )
        self.assertIn(
            "Retention days must be at least 1.",
            output.getvalue(),
        )
