<?php

declare(strict_types=1);

namespace Domain\Authentication\DTOs;

class AuthResponseDTO
{
    public function __construct(
        public readonly string $accessToken,
        public readonly string $tokenType = 'bearer',
        public readonly int $expiresIn = 3600,
        public readonly ?string $refreshToken = null,
        public readonly ?array $user = null,
    ) {}

    public function toArray(): array
    {
        return array_filter([
            'access_token' => $this->accessToken,
            'token_type' => $this->tokenType,
            'expires_in' => $this->expiresIn,
            'refresh_token' => $this->refreshToken,
            'user' => $this->user,
        ], fn ($value) => $value !== null);
    }
}
