<?php

declare(strict_types=1);

namespace Domain\Authentication\Services;

use App\Models\User;
use Domain\Authentication\Models\RefreshToken;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tymon\JWTAuth\Exceptions\JWTException;
use Tymon\JWTAuth\Facades\JWTAuth;

class TokenService
{
    private const REFRESH_TOKEN_TTL_MINUTES = 20160;
    private const TOKEN_BLACKLIST_CACHE_PREFIX = 'token_blacklist_';
    private const TOKEN_BLACKLIST_TTL_MINUTES = 1440;

    public function createAccessToken(User $user): string
    {
        try {
            return JWTAuth::fromUser($user);
        } catch (JWTException $e) {
            throw new HttpException(500, 'Could not create access token.');
        }
    }

    public function createRefreshToken(User $user, string $ipAddress, ?string $userAgent, ?string $deviceName = null): array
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

    public function rotateRefreshToken(string $refreshTokenValue): array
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

        $newAccessToken = $this->createAccessToken($user);
        ['token' => $newRefreshTokenValue, 'model' => $newRefreshTokenModel] = $this->createRefreshToken(
            $user,
            request()->ip() ?? 'unknown',
            request()->userAgent(),
        );

        $refreshToken->update(['replaced_by' => $newRefreshTokenModel->id]);

        return [
            'access_token' => $newAccessToken,
            'refresh_token' => $newRefreshTokenValue,
            'expires_in' => (int) config('jwt.ttl', 60) * 60,
            'user' => $user,
        ];
    }

    public function revokeAllUserTokens(User $user): void
    {
        RefreshToken::where('user_id', $user->id)
            ->whereNull('revoked_at')
            ->update(['revoked_at' => Carbon::now()]);

        $this->blacklistCurrentToken();
    }

    public function revokeCurrentToken(): void
    {
        $this->blacklistCurrentToken();
    }

    public function invalidateAccessToken(string $token): void
    {
        try {
            JWTAuth::setToken($token)->invalidate(true);
        } catch (JWTException $e) {
            throw new HttpException(500, 'Failed to invalidate token.');
        }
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

    public function getUserFromToken(string $token): ?User
    {
        try {
            JWTAuth::setToken($token);
            return JWTAuth::authenticate();
        } catch (JWTException $e) {
            return null;
        }
    }

    public function isTokenBlacklisted(string $token): bool
    {
        $identifier = $this->getTokenIdentifier($token);
        return Cache::has(self::TOKEN_BLACKLIST_CACHE_PREFIX . $identifier);
    }

    public function getActiveRefreshTokens(User $user, int $limit = 50): array
    {
        return RefreshToken::where('user_id', $user->id)
            ->whereNull('revoked_at')
            ->where('expires_at', '>', Carbon::now())
            ->orderBy('created_at', 'desc')
            ->limit($limit)
            ->get()
            ->toArray();
    }

    public function getRefreshTokenCount(User $user): int
    {
        return RefreshToken::where('user_id', $user->id)
            ->whereNull('revoked_at')
            ->where('expires_at', '>', Carbon::now())
            ->count();
    }

    private function blacklistCurrentToken(): void
    {
        try {
            $token = JWTAuth::parseToken();
            $identifier = $this->getTokenIdentifier($token->getToken()->get());
            Cache::put(
                self::TOKEN_BLACKLIST_CACHE_PREFIX . $identifier,
                true,
                Carbon::now()->addMinutes(self::TOKEN_BLACKLIST_TTL_MINUTES)
            );
            $token->invalidate(true);
        } catch (JWTException $e) {
            // Token might already be invalid
        }
    }

    private function getTokenIdentifier(string $token): string
    {
        try {
            $payload = JWTAuth::setToken($token)->getPayload();
            return (string) $payload->get('jti');
        } catch (JWTException $e) {
            return hash('sha256', $token);
        }
    }
}
