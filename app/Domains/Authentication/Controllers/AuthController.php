<?php

declare(strict_types=1);

namespace Domain\Authentication\Controllers;

use App\Models\User;
use Domain\Authentication\DTOs\LoginDTO;
use Domain\Authentication\DTOs\RegisterUserDTO;
use Domain\Authentication\Requests\LoginRequest;
use Domain\Authentication\Requests\RegisterRequest;
use Domain\Authentication\Services\AuthenticationService;
use Domain\Shared\Controllers\BaseApiController;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Verified;
use Illuminate\Foundation\Auth\EmailVerificationRequest;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\HttpException;

class AuthController extends BaseApiController
{
    public function __construct(
        private readonly AuthenticationService $authenticationService,
    ) {}

    public function register(RegisterRequest $request): JsonResponse
    {
        $dto = RegisterUserDTO::fromRequest($request->validated());
        $authResponse = $this->authenticationService->register($dto);

        return $this->created(
            data: $authResponse->toArray(),
            message: 'Registration successful. Please check your email to verify your account.',
        );
    }

    public function login(LoginRequest $request): JsonResponse
    {
        $dto = LoginDTO::fromRequest($request->validated());
        $authResponse = $this->authenticationService->login(
            dto: $dto,
            ipAddress: $request->ip() ?? 'unknown',
            userAgent: $request->userAgent(),
            deviceName: $request->validated('device_name'),
        );

        return $this->success(
            data: $authResponse->toArray(),
            message: 'Login successful.',
        );
    }

    public function logout(Request $request): JsonResponse
    {
        $this->authenticationService->logout();

        return $this->success(message: 'Successfully logged out.');
    }

    public function me(): JsonResponse
    {
        $user = $this->authenticationService->getAuthenticatedUser();

        return $this->success(data: [
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'email_verified_at' => $user->email_verified_at,
            'is_active' => $user->is_active,
            'roles' => $user->getRoleNames(),
            'permissions' => $user->getAllPermissions()->pluck('name'),
            'created_at' => $user->created_at,
            'updated_at' => $user->updated_at,
        ]);
    }

    public function refreshToken(Request $request): JsonResponse
    {
        $request->validate([
            'refresh_token' => ['required', 'string'],
        ]);

        $authResponse = $this->authenticationService->refreshToken($request->input('refresh_token'));

        return $this->success(data: $authResponse->toArray());
    }

    public function verifyEmail(EmailVerificationRequest $request): JsonResponse
    {
        $request->fulfill();

        event(new Verified($request->user()));

        return $this->success(message: 'Email verified successfully.');
    }

    public function resendVerificationEmail(Request $request): JsonResponse
    {
        $user = $request->user();

        if ($user->hasVerifiedEmail()) {
            return $this->error('Email is already verified.', 400);
        }

        $user->sendEmailVerificationNotification();

        return $this->success(message: 'Verification email has been resent.');
    }

    public function sendPasswordResetLink(Request $request): JsonResponse
    {
        $request->validate([
            'email' => ['required', 'email'],
        ]);

        $status = Password::sendResetLink(
            $request->only('email')
        );

        if ($status === Password::RESET_LINK_SENT) {
            return $this->success(message: __($status));
        }

        return $this->error(__($status), 400);
    }

    public function resetPassword(Request $request): JsonResponse
    {
        $request->validate([
            'token' => ['required'],
            'email' => ['required', 'email'],
            'password' => ['required', 'string', 'min:8', 'confirmed'],
        ]);

        $status = Password::reset(
            $request->only('email', 'password', 'password_confirmation', 'token'),
            function (User $user, string $password) {
                $user->forceFill([
                    'password' => Hash::make($password),
                ])->setRememberToken(Str::random(60));

                $user->save();

                event(new PasswordReset($user));
            }
        );

        if ($status === Password::PASSWORD_RESET) {
            return $this->success(message: __($status));
        }

        return $this->error(__($status), 400);
    }
}
