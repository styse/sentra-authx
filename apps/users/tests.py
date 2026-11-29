from django.test import TestCase
from django.contrib.auth import get_user_model
from django.core.cache import cache

from apps.users.models import OTP
from apps.users.services.otp import OTPService

from datetime import timedelta
from django.utils import timezone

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
        
    def test_verify_otp_with_correct_code(self):
        otp, raw_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        verified_otp = OTPService.verify_otp(
            user=self.user,
            code=raw_code,
            purpose=OTP.Purpose.LOGIN,
        )

        self.assertEqual(verified_otp.pk, otp.pk)
        self.assertIsNotNone(verified_otp.consumed_at)
        self.assertEqual(verified_otp.attempts, 1)

    def test_verify_otp_with_wrong_code(self):
        otp, raw_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        wrong_code = "000000" if raw_code != "000000" else "000001"

        with self.assertRaises(ValueError):
            OTPService.verify_otp(
                user=self.user,
                code=wrong_code,
                purpose=OTP.Purpose.LOGIN,
            )

        otp.refresh_from_db()

        self.assertEqual(otp.attempts, 1)
        self.assertIsNone(otp.consumed_at)

    def test_verify_expired_otp(self):
        otp, raw_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        otp.expires_at = timezone.now() - timedelta(minutes=1)
        otp.save(update_fields=["expires_at"])

        with self.assertRaises(ValueError):
            OTPService.verify_otp(
                user=self.user,
                code=raw_code,
                purpose=OTP.Purpose.LOGIN,
            )

        otp.refresh_from_db()

        self.assertEqual(otp.attempts, 0)
        self.assertIsNone(otp.consumed_at)
        
    def test_consumed_otp_cannot_be_reused(self):
        otp, raw_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        # First verification should succeed.
        OTPService.verify_otp(
            user=self.user,
            code=raw_code,
            purpose=OTP.Purpose.LOGIN,
        )

        # Reusing the same OTP should fail.
        with self.assertRaises(ValueError):
            OTPService.verify_otp(
                user=self.user,
                code=raw_code,
                purpose=OTP.Purpose.LOGIN,
            )

        otp.refresh_from_db()

        self.assertIsNotNone(otp.consumed_at)
        self.assertEqual(otp.attempts, 1)
        
    def test_new_otp_invalidates_previous_otp(self):
        first_otp, first_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        second_otp, second_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        first_otp.refresh_from_db()

        # The previous OTP should be consumed.
        self.assertIsNotNone(first_otp.consumed_at)

        # The new OTP should remain unused.
        self.assertIsNone(second_otp.consumed_at)

        # The previous OTP should no longer be valid.
        with self.assertRaises(ValueError):
            OTPService.verify_otp(
                user=self.user,
                code=first_code,
                purpose=OTP.Purpose.LOGIN,
            )

        # The new OTP should still be valid.
        verified_otp = OTPService.verify_otp(
            user=self.user,
            code=second_code,
            purpose=OTP.Purpose.LOGIN,
        )

        self.assertEqual(verified_otp.pk, second_otp.pk)
        self.assertIsNotNone(verified_otp.consumed_at)
        
    