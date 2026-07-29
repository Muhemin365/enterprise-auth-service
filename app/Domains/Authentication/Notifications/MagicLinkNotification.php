<?php

declare(strict_types=1);

namespace Domain\Authentication\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class MagicLinkNotification extends Notification
{
    use Queueable;

    public function __construct(
        private readonly string $token,
        private readonly int $expiresInMinutes = 15,
    ) {}

    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        $url = url("/api/v1/auth/magic-link/verify?token={$this->token}");

        return (new MailMessage)
            ->subject('Your Sign-In Link')
            ->greeting('Hello!')
            ->line('You requested a magic link to sign in to your account.')
            ->action('Sign In', $url)
            ->line("This link will expire in {$this->expiresInMinutes} minutes.")
            ->line('If you did not request this link, no further action is required.');
    }
}
