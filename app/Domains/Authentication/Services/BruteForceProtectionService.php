<?php

declare(strict_types=1);

namespace Domain\Authentication\Services;

use Domain\Authentication\Models\LoginAttempt;
use Illuminate\Support\Carbon;

class BruteForceProtectionService
{
    private const MAX_ATTEMPTS = 5;
    private const LOCKOUT_WINDOW_MINUTES = 15;
    private const DECAY_MINUTES = 1;

    public function isLockedOut(string $email, string $ipAddress): bool
    {
        $tooManyAttempts = $this->getAttempts($email, $ipAddress) >= self::MAX_ATTEMPTS;

        if ($tooManyAttempts) {
            $oldestAttempt = LoginAttempt::where('email', $email)
                ->where('success', false)
                ->where('attempted_at', '>=', Carbon::now()->subMinutes(self::LOCKOUT_WINDOW_MINUTES))
                ->oldest()
                ->first();

            if ($oldestAttempt && $oldestAttempt->attempted_at->addMinutes(self::LOCKOUT_WINDOW_MINUTES)->isFuture()) {
                return true;
            }
        }

        return false;
    }

    public function incrementAttempts(string $email, string $ipAddress): void
    {
        // LoginAttempt is already recorded in AuthenticationService
        // This is just a helper for checking lockout state
    }

    public function clearAttempts(string $email, string $ipAddress): void
    {
        // Successful login doesn't delete history but the lockout check
        // uses a time window, so old attempts naturally expire
    }

    private function getAttempts(string $email, string $ipAddress): int
    {
        return LoginAttempt::where('email', $email)
            ->where('success', false)
            ->where('attempted_at', '>=', Carbon::now()->subMinutes(self::LOCKOUT_WINDOW_MINUTES))
            ->count();
    }
}
