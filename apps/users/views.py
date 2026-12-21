from drf_spectacular.utils import OpenApiExample, extend_schema
from knox.auth import TokenAuthentication
from knox.models import AuthToken
from knox.views import LogoutAllView as KnoxLogoutAllView
from knox.views import LogoutView as KnoxLogoutView
from rest_framework import generics, status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.user_sessions.services import (
    create_user_session,
    deactivate_all_sessions_for_user,
    deactivate_session_by_token_key,
)
from apps.users.services.otp import OTPService

from .models import OTP, User
from .serializers import (
    LoginResponseSerializer,
    OTPRequestSerializer,
    OTPVerifySerializer,
    UserLoginSerializer,
    UserRegisterSerializer,
)


@extend_schema(
    tags=["Authentication"],
    examples=[
        OpenApiExample(
            "Register Example",
            value={"email": "styse011@gmail.com", "phone_number": "+49123456789", "password": "yOurp1471@ssw0rd"},
        )
    ],
    request=UserRegisterSerializer,
    summary="User Register with email/phone and password",
    responses={200: LoginResponseSerializer},
)
class RegisterView(APIView):
    permission_classes = [AllowAny]  # noqa: RUF012

    def post(self, request):
        serializer = UserRegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        
        token = AuthToken.objects.create(user)[1]

        return Response({
            "user": {
                "id": user.id,
                "email": user.email,
                "phone_number": user.phone_number,
            },
            "token": token
        }, status=status.HTTP_201_CREATED)


@extend_schema(
    tags=["Authentication"],
    examples=[
        OpenApiExample(
            "Login Example",
            value={"email": "styse011@gmail.com", "phone_number": "+49123456789", "password": "yOurp1471@ssw0rd"},
        )
    ],
    request=UserLoginSerializer,
    summary="User login with email/phone and password",
    responses={200: LoginResponseSerializer},
)
class LoginView(APIView):
    permission_classes = [AllowAny]  # noqa: RUF012

    def post(self, request):
        serializer = UserLoginSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.validated_data['user']

            _auth_token, token = AuthToken.objects.create(user)

            create_user_session(user, token, request)
            
            return Response({"token": token}, status=status.HTTP_200_OK)

        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


@extend_schema(
    tags=["Authentication"],
    summary="User logout from current device",
    responses={200: {"description": "Logged out successfully"}},
)
class LogoutView(KnoxLogoutView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [IsAuthenticated]
    
    def post(self, request, format=None):
        token_key = request.auth
        if token_key:
            deactivate_session_by_token_key(token_key)
        
        return Response({"detail": "Logged out successfully",}, status=status.HTTP_200_OK)


@extend_schema(
    tags=["Authentication"],
    summary="User logout from all devices",
    responses={200: {"description": "Logged out from all devices"}},
)
class LogoutAllView(KnoxLogoutAllView):
    
    def post(self, request, format=None):
        user = request.user
        
        deactivate_all_sessions_for_user(user)
        
        super().post(request, format=format)
        
        return Response({"detail": "Logged out from all devices"}, status=200)
    

class RequestOTPView(generics.GenericAPIView):
    serializer_class = OTPRequestSerializer
    permission_classes = [AllowAny]
    authentication_classes = [TokenAuthentication]

    def post(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        phone_number = serializer.validated_data["phone_number"]
        purpose = serializer.validated_data["purpose"]

        if purpose == OTP.Purpose.PHONE_VERIFICATION:
            if not request.user.is_authenticated:
                return Response(
                    {"detail": "Authentication required."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

            user = request.user

            if user.phone_number != phone_number:
                return Response(
                    {"detail": "Invalid phone number."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        else:
            user = User.objects.filter(
                phone_number=phone_number
            ).first()

        if user is None:
            return Response(
                {"detail": "If the account exists, an OTP will be sent."},
                status=status.HTTP_200_OK,
            )

        try:
            OTPService.create_otp(user, purpose)
        except ValueError as exc:
            return Response(
                {"detail": str(exc)},
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        return Response(
            {"detail": "If the account exists, an OTP will be sent."},
            status=status.HTTP_200_OK,
        )

@extend_schema(
    tags=["OTP Authentication"],
    request=OTPVerifySerializer,
    examples=[
        OpenApiExample(
            "Verify OTP Example",
            value={"phone_number": "+49123456789", "code": "123456"},
        )
    ],
)
class VerifyOTPView(generics.GenericAPIView):
    serializer_class = OTPVerifySerializer
    permission_classes = [AllowAny]
    authentication_classes = [TokenAuthentication]

    def post(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        phone_number = serializer.validated_data["phone_number"]
        code = serializer.validated_data["code"]
        purpose = serializer.validated_data["purpose"]

        if purpose not in [
            OTP.Purpose.LOGIN,
            OTP.Purpose.PHONE_VERIFICATION,
            ]:
            return Response(
                {"detail": "Unsupported OTP purpose."},
                status=status.HTTP_400_BAD_REQUEST,
            )
                    
        if purpose == OTP.Purpose.PHONE_VERIFICATION:
            if not request.user.is_authenticated:
                return Response(
                    {"detail": "Authentication required."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

            user = request.user

            if user.phone_number != phone_number:
                return Response(
                    {"detail": "Invalid phone number."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        else:
            user = User.objects.filter(phone_number=phone_number).first()

        if user is None:
            return Response(
                {"detail": "Invalid or expired OTP."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            OTPService.verify_otp(
                user=user,
                code=code,
                purpose=purpose,
            )
        except ValueError as exc:
            return Response(
                {"detail": str(exc)},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if purpose == OTP.Purpose.LOGIN:
            _, token = AuthToken.objects.create(user)

            create_user_session(
                user=user,
                token_key=token,
                request=request,
            )

            return Response(
                {
                    "user": {
                        "id": user.id,
                        "email": user.email,
                        "phone_number": user.phone_number,
                    },
                    "token": token,
                },
                status=status.HTTP_200_OK,
            )

        if purpose == OTP.Purpose.PHONE_VERIFICATION:
            user.is_phone_verified = True
            user.save(update_fields=["is_phone_verified"])

            return Response(
                {"detail": "Phone number verified successfully."},
                status=status.HTTP_200_OK,
            )