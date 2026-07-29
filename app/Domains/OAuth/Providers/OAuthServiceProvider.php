<?php

declare(strict_types=1);

namespace Domain\OAuth\Providers;

use Domain\Authentication\Services\TokenService;
use Domain\OAuth\Services\OAuthService;
use Illuminate\Support\ServiceProvider;

class OAuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(OAuthService::class, function ($app) {
            return new OAuthService(
                $app->make(TokenService::class),
            );
        });
    }

    public function boot(): void
    {
    }
}
