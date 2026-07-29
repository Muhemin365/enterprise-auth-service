<?php

declare(strict_types=1);

namespace Domain\OAuth\DTOs;

use Illuminate\Support\Carbon;

class OAuthUserDTO
{
    public function __construct(
        public readonly string $provider,
        public readonly string $providerId,
        public readonly string $name,
        public readonly string $email,
        public readonly ?string $avatar,
        public readonly ?string $token,
        public readonly ?string $refreshToken,
        public readonly ?string $tokenExpiresAt,
    ) {}

    public static function fromSocialiteUser(string $provider, \Laravel\Socialite\Contracts\User $socialiteUser): self
    {
        $expiresIn = $socialiteUser->expiresIn ?? null;

        return new self(
            provider: $provider,
            providerId: $socialiteUser->getId(),
            name: $socialiteUser->getName() ?? $socialiteUser->getNickname() ?? $socialiteUser->getEmail(),
            email: $socialiteUser->getEmail(),
            avatar: $socialiteUser->getAvatar(),
            token: $socialiteUser->token,
            refreshToken: $socialiteUser->refreshToken,
            tokenExpiresAt: $expiresIn ? Carbon::now()->addSeconds((int) $expiresIn)->toDateTimeString() : null,
        );
    }
}
