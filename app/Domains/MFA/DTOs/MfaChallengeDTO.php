<?php

declare(strict_types=1);

namespace Domain\MFA\DTOs;

class MfaChallengeDTO
{
    public function __construct(
        public readonly string $identifier,
        public readonly string $code,
    ) {}

    public static function fromRequest(array $data): self
    {
        return new self(
            identifier: $data['identifier'],
            code: $data['code'],
        );
    }
}
