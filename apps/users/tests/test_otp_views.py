from django.test import TestCase
from django.contrib.auth import get_user_model

from apps.users.models import OTP

from knox.models import AuthToken
from rest_framework import status
from rest_framework.test import APIClient
from django.urls import reverse
from unittest.mock import patch

User = get_user_model()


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

    def test_phone_verification_requires_authentication(self):
        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
        )

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertEqual(
            response.data["detail"],
            "Authentication required.",
        )

    @patch("apps.users.views.OTPService.create_otp")
    def test_user_cannot_request_verification_for_another_users_phone(
        self,
        mock_create_otp,
    ):
        another_user = User.objects.create_user(
            phone_number="+49111111111",
            password="TestPassword123!",
        )

        self.client.force_authenticate(user=self.user)

        response = self.client.post(
            self.url,
            {
                "phone_number": another_user.phone_number,
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.data["detail"], "Invalid phone number.")
        mock_create_otp.assert_not_called()
    
    @patch("apps.users.views.OTPService.create_otp")
    def test_authenticated_user_can_request_phone_verification(
        self,
        mock_create_otp,
    ):
        _, token = AuthToken.objects.create(self.user)

        self.client.credentials(
            HTTP_AUTHORIZATION=f"Token {token}"
        )

        response = self.client.post(
            self.url,
            {
                "phone_number": self.user.phone_number,
                "purpose": OTP.Purpose.PHONE_VERIFICATION,
            },
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        mock_create_otp.assert_called_once_with(
            self.user,
            OTP.Purpose.PHONE_VERIFICATION,
        )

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