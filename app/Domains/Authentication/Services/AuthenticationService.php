<?php

declare(strict_types=1);

namespace Domain\Authentication\Services;

use App\Models\User;
use Domain\Authentication\DTOs\AuthResponseDTO;
use Domain\Authentication\DTOs\LoginDTO;
use Domain\Authentication\DTOs\RegisterUserDTO;
use Domain\Authentication\Events\UserRegistered;
use Domain\Authentication\Models\LoginAttempt;
use Domain\Authentication\Models\RefreshToken;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tymon\JWTAuth\Exceptions\JWTException;
use Tymon\JWTAuth\Facades\JWTAuth;

class AuthenticationService
{
    private const MAX_LOGIN_ATTEMPTS = 5;
    private const LOCKOUT_TIME_MINUTES = 15;
    private const REFRESH_TOKEN_TTL_MINUTES = 20160;

    public function __construct(
        private readonly BruteForceProtectionService $bruteForceService,
    ) {}

    public function register(RegisterUserDTO $dto): AuthResponseDTO
    {
        $user = User::create([
            'name' => $dto->name,
            'email' => $dto->email,
            'password' => $dto->password,
        ]);

        event(new UserRegistered($user));

        return $this->generateAuthResponse($user);
    }

    public function login(LoginDTO $dto, string $ipAddress, ?string $userAgent, ?string $deviceName = null): AuthResponseDTO
    {
        if ($this->bruteForceService->isLockedOut($dto->email, $ipAddress)) {
            $minutes = self::LOCKOUT_TIME_MINUTES;
            throw new HttpException(429, "Too many login attempts. Please try again in {$minutes} minutes.");
        }

        $user = User::where('email', $dto->email)->first();

        if (!$user || !Hash::check($dto->password, $user->password)) {
            $this->recordLoginAttempt(null, $dto->email, $ipAddress, $userAgent, false, 'Invalid credentials');
            $this->bruteForceService->incrementAttempts($dto->email, $ipAddress);
            throw new HttpException(401, 'Invalid email or password.');
        }

        if (!$user->is_active) {
            $this->recordLoginAttempt($user->id, $dto->email, $ipAddress, $userAgent, false, 'Account deactivated');
            throw new HttpException(403, 'Your account has been deactivated.');
        }

        $this->bruteForceService->clearAttempts($dto->email, $ipAddress);

        $token = JWTAuth::fromUser($user);
        ['token' => $refreshTokenValue, 'model' => $refreshTokenModel] = $this->createRefreshToken($user, $ipAddress, $userAgent, $deviceName);

        $user->update([
            'last_login_at' => Carbon::now(),
            'last_login_ip' => $ipAddress,
        ]);

        $this->recordLoginAttempt($user->id, $dto->email, $ipAddress, $userAgent, true, null);

        return new AuthResponseDTO(
            accessToken: $token,
            expiresIn: (int) config('jwt.ttl', 60) * 60,
            refreshToken: $refreshTokenValue,
            user: $this->formatUserResponse($user),
        );
    }

    public function logout(): void
    {
        try {
            $token = JWTAuth::parseToken();
            $user = $token->authenticate();

            if ($user) {
                RefreshToken::where('user_id', $user->id)
                    ->whereNull('revoked_at')
                    ->update(['revoked_at' => Carbon::now()]);
            }

            $token->invalidate(true);
        } catch (JWTException $e) {
            throw new HttpException(500, 'Failed to logout. Please try again.');
        }
    }

    public function refreshToken(string $refreshTokenValue): AuthResponseDTO
    {
        $refreshToken = RefreshToken::where('token', hash('sha256', $refreshTokenValue))
            ->whereNull('revoked_at')
            ->first();

        if (!$refreshToken || $refreshToken->isExpired()) {
            throw new HttpException(401, 'Invalid or expired refresh token.');
        }

        $user = $refreshToken->user;

        if (!$user || !$user->is_active) {
            throw new HttpException(401, 'User account not found or deactivated.');
        }

        $refreshToken->revoke();

        try {
            $newAccessToken = JWTAuth::fromUser($user);
        } catch (JWTException $e) {
            throw new HttpException(500, 'Could not generate new token.');
        }

        ['token' => $newRefreshTokenValue, 'model' => $newRefreshTokenModel] = $this->createRefreshToken(
            $user,
            request()->ip() ?? 'unknown',
            request()->userAgent(),
        );

        $refreshToken->update(['replaced_by' => $newRefreshTokenModel->id]);

        return new AuthResponseDTO(
            accessToken: $newAccessToken,
            expiresIn: (int) config('jwt.ttl', 60) * 60,
            refreshToken: $newRefreshTokenValue,
            user: $this->formatUserResponse($user),
        );
    }

    public function getAuthenticatedUser(): User
    {
        try {
            $user = JWTAuth::parseToken()->authenticate();
        } catch (JWTException $e) {
            throw new HttpException(401, 'Unauthenticated.');
        }

        if (!$user) {
            throw new HttpException(404, 'User not found.');
        }

        return $user;
    }

    private function generateAuthResponse(User $user): AuthResponseDTO
    {
        try {
            $token = JWTAuth::fromUser($user);
        } catch (JWTException $e) {
            throw new HttpException(500, 'Could not create authentication token.');
        }

        ['token' => $tokenValue, 'model' => $refreshTokenModel] = $this->createRefreshToken(
            $user,
            request()->ip() ?? 'unknown',
            request()->userAgent(),
        );

        return new AuthResponseDTO(
            accessToken: $token,
            expiresIn: (int) config('jwt.ttl', 60) * 60,
            refreshToken: $tokenValue,
            user: $this->formatUserResponse($user),
        );
    }

    private function createRefreshToken(User $user, string $ipAddress, ?string $userAgent, ?string $deviceName = null): array
    {
        $tokenValue = Str::random(64);
        $hashedToken = hash('sha256', $tokenValue);

        $model = RefreshToken::create([
            'user_id' => $user->id,
            'token' => $hashedToken,
            'expires_at' => Carbon::now()->addMinutes(self::REFRESH_TOKEN_TTL_MINUTES),
            'device_info' => $deviceName,
            'ip_address' => $ipAddress,
            'user_agent' => $userAgent,
        ]);

        return ['token' => $tokenValue, 'model' => $model];
    }

    private function recordLoginAttempt(?int $userId, string $email, string $ipAddress, ?string $userAgent, bool $success, ?string $failureReason): void
    {
        LoginAttempt::create([
            'user_id' => $userId,
            'email' => $email,
            'ip_address' => $ipAddress,
            'user_agent' => $userAgent,
            'success' => $success,
            'failure_reason' => $failureReason,
            'attempted_at' => Carbon::now(),
        ]);
    }

    private function formatUserResponse(User $user): array
    {
        return [
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'email_verified' => $user->hasVerifiedEmail(),
            'roles' => $user->getRoleNames(),
            'permissions' => $user->getAllPermissions()->pluck('name'),
        ];
    }
}
