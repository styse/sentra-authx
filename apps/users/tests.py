from django.test import TestCase
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command

from apps.users.models import OTP
from apps.users.services.otp import OTPService

from datetime import timedelta
from django.utils import timezone

from knox.models import AuthToken
from rest_framework import status
from rest_framework.test import APIClient
from django.urls import reverse
from unittest.mock import patch

from io import StringIO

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
        
    def test_otp_maximum_verify_attempts(self):
        otp, raw_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        wrong_code = "000000" if raw_code != "000000" else "000001"

        for _ in range(otp.max_attempts):
            with self.assertRaises(ValueError):
                OTPService.verify_otp(
                    user=self.user,
                    code=wrong_code,
                    purpose=OTP.Purpose.LOGIN,
                )

        otp.refresh_from_db()

        self.assertEqual(otp.attempts, otp.max_attempts)
        self.assertIsNone(otp.consumed_at)

        # An additional attempt must be rejected without increasing the counter.
        with self.assertRaises(ValueError):
            OTPService.verify_otp(
                user=self.user,
                code=wrong_code,
                purpose=OTP.Purpose.LOGIN,
            )

        otp.refresh_from_db()

        self.assertEqual(otp.attempts, otp.max_attempts)
        
    def test_otp_cannot_be_used_for_different_purpose(self):
        otp, raw_code = OTPService.create_otp(
            user=self.user,
            purpose=OTP.Purpose.LOGIN,
        )

        # The login OTP must not work for password reset.
        with self.assertRaises(ValueError):
            OTPService.verify_otp(
                user=self.user,
                code=raw_code,
                purpose=OTP.Purpose.PASSWORD_RESET,
            )

        # The original login OTP should remain valid.
        otp.refresh_from_db()

        self.assertIsNone(otp.consumed_at)
        self.assertEqual(otp.attempts, 0)

        verified_otp = OTPService.verify_otp(
            user=self.user,
            code=raw_code,
            purpose=OTP.Purpose.LOGIN,
        )

        self.assertEqual(verified_otp.pk, otp.pk)
        self.assertIsNotNone(verified_otp.consumed_at)

    def test_otp_send_rate_limit(self):
        for _ in range(OTPService.MAX_SEND_ATTEMPTS):
            OTPService.create_otp(
                user=self.user,
                purpose=OTP.Purpose.LOGIN,
            )

        with self.assertRaises(ValueError):
            OTPService.create_otp(
                user=self.user,
                purpose=OTP.Purpose.LOGIN,
            )

        self.assertEqual(
            OTP.objects.filter(
                user=self.user,
                purpose=OTP.Purpose.LOGIN,
            ).count(),
            OTPService.MAX_SEND_ATTEMPTS,
        )
        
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

class RequestOTPViewTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            phone_number="+49123456789",
            password="TestPassword123!",
        )
        self.url = reverse("otp-request")
        
    @patch("apps.users.views.OTPService.create_otp")
    def test_request_otp_for_existing_user(self, mock_create_otp):
        mock_create_otp.return_value = (None, "123456")

        response = self.client.post(
            self.url,
            {
                "phone_number": "+49123456789",
                "purpose": OTP.Purpose.LOGIN,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.data["detail"],
            "If the account exists, an OTP will be sent.",
        )
        mock_create_otp.assert_called_once_with(
            self.user,
            OTP.Purpose.LOGIN,
        )

    def test_request_otp_for_unknown_phone_number(self):
        response = self.client.post(
            self.url,
            {
                "phone_number": "+49111111111",
                "purpose": OTP.Purpose.LOGIN,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.data["detail"],
            "If the account exists, an OTP will be sent.",
        )
        
    @patch("apps.users.views.OTPService.create_otp")
    def test_request_otp_rate_limit(self, mock_create_otp):
        mock_create_otp.side_effect = ValueError(
            "Too many OTP requests. Try again later."
        )

        response = self.client.post(
            self.url,
            {
                "phone_number": "+49123456789",
                "purpose": OTP.Purpose.LOGIN,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 429)
        self.assertEqual(
            response.data["detail"],
            "Too many OTP requests. Try again later.",
        )
        mock_create_otp.assert_called_once()
        
    @patch("apps.users.views.OTPService.create_otp")
    def test_request_otp_with_invalid_data(self, mock_create_otp):
        response = self.client.post(
            self.url,
            {
                "purpose": OTP.Purpose.LOGIN,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        mock_create_otp.assert_not_called() 

class VerifyOTPViewTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            phone_number="+49123456789",
            password="TestPassword123!",
        )
        self.url = reverse("otp-verify")
        
    @patch("apps.users.views.create_user_session")
    @patch("apps.users.views.AuthToken.objects.create")
    @patch("apps.users.views.OTPService.verify_otp")
    def test_verify_otp_success(
        self,
        mock_verify_otp,
        mock_create_token,
        mock_create_session,
    ):
        mock_verify_otp.return_value = object()
        mock_create_token.return_value = (None, "fake-token")

        response = self.client.post(
            self.url,
            {
                "phone_number": "+49123456789",
                "code": "123456",
                "purpose": OTP.Purpose.LOGIN,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["token"], "fake-token")
        self.assertEqual(
            response.data["user"]["phone_number"],
            self.user.phone_number,
        )

        mock_verify_otp.assert_called_once_with(
            user=self.user,
            code="123456",
            purpose=OTP.Purpose.LOGIN,
        )
        mock_create_token.assert_called_once_with(self.user)
        mock_create_session.assert_called_once()
        
    @patch("apps.users.views.create_user_session")
    @patch("apps.users.views.AuthToken.objects.create")
    @patch("apps.users.views.OTPService.verify_otp")
    def test_verify_otp_invalid(
        self,
        mock_verify_otp,
        mock_create_token,
        mock_create_session,
    ):
        mock_verify_otp.side_effect = ValueError(
            "Invalid or expired OTP."
        )

        response = self.client.post(
            self.url,
            {
                "phone_number": "+49123456789",
                "code": "123456",
                "purpose": OTP.Purpose.LOGIN,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.data["detail"],
            "Invalid or expired OTP.",
        )

        mock_create_token.assert_not_called()
        mock_create_session.assert_not_called()
        
    @patch("apps.users.views.create_user_session")
    @patch("apps.users.views.AuthToken.objects.create")
    @patch("apps.users.views.OTPService.verify_otp")
    def test_verify_otp_for_unknown_user(
        self,
        mock_verify_otp,
        mock_create_token,
        mock_create_session,
    ):
        response = self.client.post(
            self.url,
            {
                "phone_number": "+49111111111",
                "code": "123456",
                "purpose": OTP.Purpose.LOGIN,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.data["detail"],
            "Invalid or expired OTP.",
        )

        mock_verify_otp.assert_not_called()
        mock_create_token.assert_not_called()
        mock_create_session.assert_not_called()
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_verify_otp_with_invalid_data(self, mock_verify_otp):
        response = self.client.post(
            self.url,
            {
                "phone_number": "+49123456789",
                "purpose": OTP.Purpose.LOGIN,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        mock_verify_otp.assert_not_called()
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_verify_phone_verification_success(self, mock_verify_otp):
        mock_verify_otp.return_value = object()
        self.client.force_authenticate(user=self.user)
        
        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 200)
        
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_phone_verified)
        self.assertEqual(
            response.data["detail"],
            "Phone number verified successfully.",
        )

        mock_verify_otp.assert_called_once_with(
            user=self.user,
            code="123456",
            purpose=OTP.Purpose.PHONE_VERIFICATION,
        )
    
    @patch("apps.users.views.OTPService.verify_otp")
    def test_verify_otp_with_invalid_purpose(self, mock_verify_otp):
        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "code": "123456",
                "purpose": "INVALID_PURPOSE",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        mock_verify_otp.assert_not_called()
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_invalid_otp_does_not_verify_phone(self, mock_verify_otp):
        mock_verify_otp.side_effect = ValueError("Invalid or expired OTP.")
        self.client.force_authenticate(user=self.user)
        
        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)

        self.user.refresh_from_db()
        self.assertFalse(self.user.is_phone_verified)
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_phone_verification_requires_authentication(self, mock_verify_otp):
        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.data["detail"],
            "Authentication required.",
        )

        mock_verify_otp.assert_not_called()
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_user_cannot_verify_another_users_phone(self, mock_verify_otp):
        another_user = User.objects.create_user(
            phone_number="+49111111111",
            password="TestPassword123!",
        )

        self.client.force_authenticate(user=self.user)

        response = self.client.post(
            self.url,
            {
                "phone_number": another_user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data["detail"], "Invalid phone number.")

        mock_verify_otp.assert_not_called()
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_phone_verification_with_valid_knox_token(self, mock_verify_otp):
        mock_verify_otp.return_value = object()

        _, token = AuthToken.objects.create(self.user)

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Token {token}"
        )

        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 200)

        self.user.refresh_from_db()
        self.assertTrue(self.user.is_phone_verified)

        mock_verify_otp.assert_called_once_with(
            user=self.user,
            code="123456",
            purpose=OTP.Purpose.PHONE_VERIFICATION,
        )
        
    def test_phone_verification_with_invalid_token(self):
        self.client.credentials(
            HTTP_AUTHORIZATION="Token invalid-token"
        )

        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 401)

        self.user.refresh_from_db()
        self.assertFalse(self.user.is_phone_verified)
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_phone_verification_uses_authenticated_user(
        self,
        mock_verify_otp,
    ):
        another_user = User.objects.create_user(
            phone_number="+49111111111",
            password="TestPassword123!",
        )

        _, token = AuthToken.objects.create(another_user)

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Token {token}"
        )

        response = self.client.post(
            self.url,
            {
                "phone_number": another_user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 200)

        another_user.refresh_from_db()
        self.assertTrue(another_user.is_phone_verified)

        self.user.refresh_from_db()
        self.assertFalse(self.user.is_phone_verified)

        mock_verify_otp.assert_called_once_with(
            user=another_user,
            code="123456",
            purpose=OTP.Purpose.PHONE_VERIFICATION,
        )
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_valid_token_cannot_verify_another_users_phone(
        self,
        mock_verify_otp,
    ):
        another_user = User.objects.create_user(
            phone_number="+49111111111",
            password="TestPassword123!",
        )

        _, token = AuthToken.objects.create(self.user)

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Token {token}"
        )

        response = self.client.post(
            self.url,
            {
                "phone_number": another_user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.data["detail"],
            "Invalid phone number.",
        )

        mock_verify_otp.assert_not_called()

        another_user.refresh_from_db()
        self.assertFalse(another_user.is_phone_verified)
        
    @patch("apps.users.views.OTPService.verify_otp")
    def test_verify_otp_with_unsupported_purpose(self, mock_verify_otp):
        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "code": "123456",
                "purpose": OTP.Purpose.PASSWORD_RESET,
            },
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(
            response.data["detail"],
            "Unsupported OTP purpose.",
        )
        mock_verify_otp.assert_not_called()