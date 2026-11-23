from django.test import TestCase
from django.contrib.auth import get_user_model
from django.core.cache import cache

from apps.users.models import OTP
from apps.users.services.otp import OTPService


User = get_user_model()


class OTPServiceTests(TestCase):

    def setUp(self):
        cache.clear()

        self.user = User.objects.create_user(
            phone_number="+989121234567",
            password="TestPassword123!",
        )

    def test_generate_code_returns_six_digits(self):
        code = OTPService.generate_code()

        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())

    def test_create_otp_stores_hashed_code(self):
        otp, raw_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        # Verify the OTP record was created.
        self.assertTrue(OTP.objects.filter(pk=otp.pk).exists())

        # Verify the raw code is not stored in the database.
        self.assertNotEqual(otp.code_hash, raw_code)

        # Verify the stored hash matches the raw code.
        self.assertEqual(
            otp.code_hash,
            OTPService.hash_code(raw_code),
        )

        # Verify the OTP has the correct purpose.
        self.assertEqual(otp.purpose, OTP.Purpose.LOGIN)

        # Verify the OTP expires in the future.
        self.assertGreater(otp.expires_at, otp.created_at)