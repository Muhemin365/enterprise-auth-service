<?php

declare(strict_types=1);

namespace Domain\MFA\Providers;

use Domain\MFA\Services\MfaService;
use Illuminate\Support\ServiceProvider;
use PragmaRX\Google2FA\Google2FA;

class MFAServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(Google2FA::class);
        $this->app->singleton(MfaService::class, function ($app) {
            return new MfaService(
                $app->make(Google2FA::class),
            );
        });
    }

    public function boot(): void
    {
        $this->loadRoutesFrom(__DIR__ . '/../Routes/api.php');
    }
}
