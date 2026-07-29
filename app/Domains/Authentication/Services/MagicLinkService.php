<?php

declare(strict_types=1);

namespace Domain\Authentication\Services;

use App\Models\User;
use Domain\Authentication\DTOs\AuthResponseDTO;
use Domain\Authentication\Models\MagicLink;
use Domain\Authentication\Notifications\MagicLinkNotification;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tymon\JWTAuth\Exceptions\JWTException;
use Tymon\JWTAuth\Facades\JWTAuth;

class MagicLinkService
{
    private const MAGIC_LINK_TTL_MINUTES = 15;
    private const RATE_LIMIT_ATTEMPTS = 3;
    private const RATE_LIMIT_DECAY_MINUTES = 60;

    public function __construct(
        private readonly TokenService $tokenService,
    ) {}

    public function send(string $email, string $ipAddress, ?string $userAgent): void
    {
        $rateLimitKey = "magic-link:{$email}:{$ipAddress}";

        if (RateLimiter::tooManyAttempts($rateLimitKey, self::RATE_LIMIT_ATTEMPTS)) {
            $seconds = RateLimiter::availableIn($rateLimitKey);
            throw new HttpException(429, "Too many requests. Please try again in {$seconds} seconds.");
        }

        RateLimiter::hit($rateLimitKey, self::RATE_LIMIT_DECAY_MINUTES * 60);

        $user = User::where('email', $email)->first();

        if (!$user) {
            return;
        }

        if (!$user->is_active) {
            return;
        }

        $tokenValue = Str::random(64);
        $hashedToken = hash('sha256', $tokenValue);

        MagicLink::where('user_id', $user->id)
            ->whereNull('used_at')
            ->where('expires_at', '>', Carbon::now())
            ->update(['used_at' => Carbon::now()]);

        MagicLink::create([
            'user_id' => $user->id,
            'token' => $hashedToken,
            'expires_at' => Carbon::now()->addMinutes(self::MAGIC_LINK_TTL_MINUTES),
            'ip_address' => $ipAddress,
            'user_agent' => $userAgent,
        ]);

        $user->notify(new MagicLinkNotification(
            token: $tokenValue,
            expiresInMinutes: self::MAGIC_LINK_TTL_MINUTES,
        ));
    }

    public function verify(string $tokenValue, string $ipAddress): AuthResponseDTO
    {
        $hashedToken = hash('sha256', $tokenValue);

        $magicLink = MagicLink::where('token', $hashedToken)
            ->whereNull('used_at')
            ->first();

        if (!$magicLink || $magicLink->isExpired()) {
            throw new HttpException(401, 'Invalid or expired magic link.');
        }

        $user = $magicLink->user;

        if (!$user || !$user->is_active) {
            throw new HttpException(401, 'User account not found or deactivated.');
        }

        $magicLink->markAsUsed();

        if (!$user->hasVerifiedEmail()) {
            $user->markEmailAsVerified();
        }

        $user->update([
            'last_login_at' => Carbon::now(),
            'last_login_ip' => $ipAddress,
        ]);

        try {
            $accessToken = $this->tokenService->createAccessToken($user);
        } catch (JWTException $e) {
            throw new HttpException(500, 'Could not create authentication token.');
        }

        ['token' => $refreshToken] = $this->tokenService->createRefreshToken(
            $user,
            $ipAddress,
            request()->userAgent(),
        );

        return new AuthResponseDTO(
            accessToken: $accessToken,
            expiresIn: (int) config('jwt.ttl', 60) * 60,
            refreshToken: $refreshToken,
            user: $this->formatUserResponse($user),
        );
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
