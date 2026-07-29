<?php

declare(strict_types=1);

namespace Domain\Authentication\Providers;

use Domain\Authentication\Console\PruneExpiredTokens;
use Domain\Authentication\Events\UserRegistered;
use Domain\Authentication\Listeners\SendEmailVerificationNotification;
use Domain\Authentication\Services\AuthenticationService;
use Domain\Authentication\Services\BruteForceProtectionService;
use Domain\Authentication\Services\MagicLinkService;
use Domain\Authentication\Services\TokenService;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;

class AuthenticationServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(BruteForceProtectionService::class);
        $this->app->singleton(AuthenticationService::class, function ($app) {
            return new AuthenticationService(
                $app->make(BruteForceProtectionService::class),
            );
        });
        $this->app->singleton(TokenService::class);
        $this->app->singleton(MagicLinkService::class, function ($app) {
            return new MagicLinkService(
                $app->make(TokenService::class),
            );
        });
    }

    public function boot(): void
    {
        Event::listen(
            UserRegistered::class,
            SendEmailVerificationNotification::class,
        );

        if ($this->app->runningInConsole()) {
            $this->commands([
                PruneExpiredTokens::class,
            ]);
        }
    }
}
