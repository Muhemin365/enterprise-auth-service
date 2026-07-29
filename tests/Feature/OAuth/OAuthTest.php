<?php

declare(strict_types=1);

namespace Tests\Feature\OAuth;

use App\Models\User;
use Domain\OAuth\Models\OAuthAccount;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\User as SocialiteTwoUser;
use Tests\TestCase;

class OAuthTest extends TestCase
{
    use RefreshDatabase;

    private function makeSocialiteUser(array $overrides = []): SocialiteTwoUser
    {
        $user = new SocialiteTwoUser();
        $defaults = [
            'id' => '12345',
            'name' => 'John OAuth',
            'nickname' => 'john_oauth',
            'email' => 'john@oauth.com',
            'avatar' => 'https://avatars.example.com/john',
            'token' => 'social-token-123',
            'refreshToken' => 'social-refresh-123',
            'expiresIn' => 3600,
        ];

        foreach (array_merge($defaults, $overrides) as $key => $value) {
            $user->{$key} = $value;
        }

        return $user;
    }

    private function mockSocialiteDriver(string $provider, SocialiteTwoUser $socialiteUser): void
    {
        $driver = \Mockery::mock('Laravel\Socialite\Contracts\Provider');
        $driver->shouldReceive('stateless')->andReturn($driver);
        $driver->shouldReceive('redirect->getTargetUrl')->andReturn("https://{$provider}.com/oauth/authorize?state=xxx");
        $driver->shouldReceive('user')->andReturn($socialiteUser);

        Socialite::shouldReceive('driver')
            ->with($provider)
            ->andReturn($driver);
    }

    public function test_providers_list(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
            'services.google' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $response = $this->getJson('/api/v1/oauth/providers');

        $response->assertStatus(200)
            ->assertJsonStructure([
                'data' => ['providers'],
            ]);
    }

    public function test_redirect_returns_url(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $response = $this->getJson('/api/v1/oauth/github/redirect');

        $response->assertStatus(200)
            ->assertJsonStructure([
                'data' => ['provider', 'redirect_url'],
            ]);
    }

    public function test_redirect_fails_for_unconfigured_provider(): void
    {
        $response = $this->getJson('/api/v1/oauth/github/redirect');

        $response->assertStatus(400);
    }

    public function test_callback_creates_new_user(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $this->mockSocialiteDriver('github', $this->makeSocialiteUser());

        $response = $this->getJson('/api/v1/oauth/github/callback');

        $response->assertStatus(200)
            ->assertJsonStructure([
                'data' => [
                    'access_token',
                    'token_type',
                    'expires_in',
                    'refresh_token',
                    'user',
                ],
            ]);

        $this->assertDatabaseHas('users', ['email' => 'john@oauth.com']);
        $this->assertDatabaseHas('oauth_accounts', [
            'provider' => 'github',
            'provider_id' => '12345',
        ]);
    }

    public function test_callback_logs_existing_user(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $user = User::factory()->create(['email' => 'john@oauth.com', 'email_verified_at' => now()]);

        OAuthAccount::create([
            'user_id' => $user->id,
            'provider' => 'github',
            'provider_id' => '12345',
            'provider_email' => 'john@oauth.com',
            'token' => 'old-token',
            'refresh_token' => 'old-refresh',
        ]);

        $this->mockSocialiteDriver('github', $this->makeSocialiteUser());

        $response = $this->getJson('/api/v1/oauth/github/callback');

        $response->assertStatus(200);

        $this->assertDatabaseHas('oauth_accounts', [
            'provider' => 'github',
            'provider_id' => '12345',
            'token' => 'social-token-123',
            'refresh_token' => 'social-refresh-123',
        ]);
    }

    public function test_callback_links_to_existing_email(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $user = User::factory()->create(['email' => 'john@oauth.com', 'email_verified_at' => now()]);

        $this->mockSocialiteDriver('github', $this->makeSocialiteUser(['id' => '67890']));

        $this->getJson('/api/v1/oauth/github/callback');

        $this->assertDatabaseHas('oauth_accounts', [
            'user_id' => $user->id,
            'provider' => 'github',
            'provider_id' => '67890',
        ]);
    }

    public function test_callback_fails_for_deactivated_user(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $user = User::factory()->create([
            'email' => 'john@oauth.com',
            'is_active' => false,
            'email_verified_at' => now(),
        ]);

        OAuthAccount::create([
            'user_id' => $user->id,
            'provider' => 'github',
            'provider_id' => '12345',
            'provider_email' => 'john@oauth.com',
        ]);

        $this->mockSocialiteDriver('github', $this->makeSocialiteUser());

        $response = $this->getJson('/api/v1/oauth/github/callback');

        $response->assertStatus(403);
    }

    public function test_list_accounts(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        OAuthAccount::create([
            'user_id' => $user->id,
            'provider' => 'github',
            'provider_id' => '12345',
            'provider_email' => 'john@github.com',
            'avatar' => 'https://avatars.example.com/john',
        ]);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->getJson('/api/v1/oauth/accounts');

        $response->assertStatus(200)
            ->assertJsonStructure([
                'data' => [
                    'accounts' => [
                        ['id', 'provider', 'provider_email', 'avatar', 'created_at', 'token_expired'],
                    ],
                ],
            ]);
    }

    public function test_unlink_account(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $user = User::factory()->create(['password' => bcrypt('password')]);
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        OAuthAccount::create([
            'user_id' => $user->id,
            'provider' => 'github',
            'provider_id' => '12345',
        ]);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->deleteJson('/api/v1/oauth/github/unlink');

        $response->assertStatus(200);

        $this->assertDatabaseMissing('oauth_accounts', [
            'user_id' => $user->id,
            'provider' => 'github',
        ]);
    }

    public function test_cannot_unlink_last_auth_method_without_password(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $user = User::factory()->create();
        \Illuminate\Support\Facades\DB::table('users')
            ->where('id', $user->id)
            ->update(['password' => '']);
        $user = $user->fresh();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        OAuthAccount::create([
            'user_id' => $user->id,
            'provider' => 'github',
            'provider_id' => '12345',
        ]);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->deleteJson('/api/v1/oauth/github/unlink');

        $response->assertStatus(422);
    }

    public function test_link_redirect_requires_auth(): void
    {
        $response = $this->getJson('/api/v1/oauth/github/link');

        $response->assertStatus(401);
    }

    public function test_link_callback_requires_auth(): void
    {
        $response = $this->getJson('/api/v1/oauth/github/link/callback?link_token=1234567890123456789012345678901234567890');

        $response->assertStatus(401);
    }

    public function test_callback_creates_verified_email_user(): void
    {
        config([
            'services.github' => ['client_id' => 'test', 'client_secret' => 'test', 'redirect' => '/callback'],
        ]);

        $this->mockSocialiteDriver('github', $this->makeSocialiteUser());

        $this->getJson('/api/v1/oauth/github/callback');

        $this->assertDatabaseHas('users', [
            'email' => 'john@oauth.com',
        ]);

        $user = User::where('email', 'john@oauth.com')->first();
        $this->assertNotNull($user->email_verified_at);
    }
}
