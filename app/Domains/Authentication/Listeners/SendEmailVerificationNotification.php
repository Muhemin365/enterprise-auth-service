<?php

declare(strict_types=1);

namespace Domain\Authentication\Listeners;

use Domain\Authentication\Events\UserRegistered;
use Illuminate\Contracts\Auth\MustVerifyEmail;

class SendEmailVerificationNotification
{
    public function handle(UserRegistered $event): void
    {
        if ($event->user instanceof MustVerifyEmail && !$event->user->hasVerifiedEmail()) {
            $event->user->sendEmailVerificationNotification();
        }
    }
}
