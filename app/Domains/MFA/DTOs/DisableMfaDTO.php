<?php

declare(strict_types=1);

namespace Domain\MFA\DTOs;

class DisableMfaDTO
{
    public function __construct(
        public readonly string $password,
    ) {}

    public static function fromRequest(array $data): self
    {
        return new self(
            password: $data['password'],
        );
    }
}
