<?php

declare(strict_types=1);

namespace Domain\MFA\DTOs;

class EnableMfaDTO
{
    public function __construct(
        public readonly string $code,
    ) {}

    public static function fromRequest(array $data): self
    {
        return new self(
            code: $data['code'],
        );
    }
}
