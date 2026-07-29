<?php

declare(strict_types=1);

namespace Domain\Shared\Providers;

use Illuminate\Support\ServiceProvider;

class DomainServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->register(\Domain\Authentication\Providers\AuthenticationServiceProvider::class);
        $this->app->register(\Domain\Users\Providers\UsersServiceProvider::class);
        $this->app->register(\Domain\Roles\Providers\RolesServiceProvider::class);
        $this->app->register(\Domain\Permissions\Providers\PermissionsServiceProvider::class);
        $this->app->register(\Domain\Sessions\Providers\SessionsServiceProvider::class);
        $this->app->register(\Domain\OAuth\Providers\OAuthServiceProvider::class);
        $this->app->register(\Domain\MFA\Providers\MFAServiceProvider::class);
        $this->app->register(\Domain\Audit\Providers\AuditServiceProvider::class);
        $this->app->register(\Domain\ApiKeys\Providers\ApiKeysServiceProvider::class);
    }

    public function boot(): void
    {
        $this->loadDomainRoutes('Authentication');
        $this->loadDomainRoutes('Users');
        $this->loadDomainRoutes('Roles');
        $this->loadDomainRoutes('Sessions');
        $this->loadDomainRoutes('OAuth');
        $this->loadDomainRoutes('MFA');
        $this->loadDomainRoutes('ApiKeys');
    }

    private function loadDomainRoutes(string $domain): void
    {
        $path = base_path("app/Domains/{$domain}/Routes/api.php");
        if (file_exists($path)) {
            $this->loadRoutesFrom($path);
        }
    }
}
