<?php

declare(strict_types=1);

namespace Tests\Feature\Authentication;

use App\Models\User;
use Domain\Authentication\Models\RefreshToken;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Tests\TestCase;

class TokenTest extends TestCase
{
    use RefreshDatabase;

    public function test_refresh_token_fails_with_invalid_token(): void
    {
        $response = $this->postJson('/api/v1/auth/refresh-token', [
            'refresh_token' => 'invalid-token-value',
        ]);

        $response->assertStatus(401)
            ->assertJson([
                'status' => 'error',
            ]);
    }

    public function test_refresh_token_fails_for_deactivated_user(): void
    {
        $user = User::factory()->create(['is_active' => true]);

        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $refreshToken = $loginResponse->json('data.refresh_token');

        $user->update(['is_active' => false]);

        $response = $this->postJson('/api/v1/auth/refresh-token', [
            'refresh_token' => $refreshToken,
        ]);

        $response->assertStatus(401);
    }

    public function test_multiple_refresh_tokens_can_be_active(): void
    {
        $user = User::factory()->create();

        $firstLogin = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $secondLogin = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $firstRefreshToken = $firstLogin->json('data.refresh_token');
        $secondRefreshToken = $secondLogin->json('data.refresh_token');

        $this->assertNotNull($firstRefreshToken);
        $this->assertNotNull($secondRefreshToken);
        $this->assertNotEquals($firstRefreshToken, $secondRefreshToken);

        $refreshCount = RefreshToken::where('user_id', $user->id)
            ->whereNull('revoked_at')
            ->count();

        $this->assertEquals(2, $refreshCount);
    }

    public function test_expired_refresh_token_cannot_be_used(): void
    {
        $user = User::factory()->create();

        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $refreshTokenValue = $loginResponse->json('data.refresh_token');

        $refreshToken = RefreshToken::where('user_id', $user->id)->first();
        $refreshToken->update(['expires_at' => Carbon::now()->subMinute()]);

        $response = $this->postJson('/api/v1/auth/refresh-token', [
            'refresh_token' => $refreshTokenValue,
        ]);

        $response->assertStatus(401);
    }

    public function test_prune_expired_tokens_command(): void
    {
        $user = User::factory()->create();

        $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        RefreshToken::where('user_id', $user->id)
            ->update(['expires_at' => Carbon::now()->subDays(2)]);

        $this->assertEquals(1, RefreshToken::count());

        Artisan::call('auth:prune-tokens --hours=24');

        $this->assertEquals(0, RefreshToken::count());
    }

    public function test_prune_expired_tokens_dry_run(): void
    {
        $user = User::factory()->create();

        $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        RefreshToken::where('user_id', $user->id)
            ->update(['expires_at' => Carbon::now()->subDays(2)]);

        $this->assertEquals(1, RefreshToken::count());

        Artisan::call('auth:prune-tokens --hours=24 --dry-run');

        $this->assertEquals(1, RefreshToken::count());
    }
}
