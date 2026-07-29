<?php

declare(strict_types=1);

namespace Tests\Feature\Authentication;

use App\Models\User;
use Domain\Authentication\Models\MagicLink;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Notification;
use Tests\TestCase;

class MagicLinkTest extends TestCase
{
    use RefreshDatabase;

    public function test_send_magic_link_returns_success(): void
    {
        Notification::fake();

        $user = User::factory()->create();

        $response = $this->postJson('/api/v1/auth/magic-link/send', [
            'email' => $user->email,
        ]);

        $response->assertStatus(200)
            ->assertJson([
                'message' => 'If the email exists in our system, a magic link has been sent.',
            ]);
    }

    public function test_send_magic_link_does_not_reveal_non_existent_emails(): void
    {
        $response = $this->postJson('/api/v1/auth/magic-link/send', [
            'email' => 'nonexistent@example.com',
        ]);

        $response->assertStatus(200);
    }

    public function test_send_magic_link_validates_email(): void
    {
        $response = $this->postJson('/api/v1/auth/magic-link/send', []);

        $response->assertStatus(422);
    }

    public function test_verify_magic_link_authenticates_user(): void
    {
        $user = User::factory()->create();

        $tokenValue = $this->createMagicLinkForUser($user);

        $response = $this->postJson('/api/v1/auth/magic-link/verify', [
            'token' => $tokenValue,
        ]);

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

        $this->assertDatabaseHas('magic_links', [
            'user_id' => $user->id,
        ]);

        $magicLink = MagicLink::where('user_id', $user->id)->first();
        $this->assertNotNull($magicLink->used_at);
    }

    public function test_verify_magic_link_fails_with_invalid_token(): void
    {
        $response = $this->postJson('/api/v1/auth/magic-link/verify', [
            'token' => 'invalid-token-value',
        ]);

        $response->assertStatus(401);
    }

    public function test_verify_magic_link_fails_with_expired_token(): void
    {
        $user = User::factory()->create();

        $tokenValue = $this->createMagicLinkForUser($user);

        MagicLink::where('user_id', $user->id)
            ->update(['expires_at' => Carbon::now()->subMinute()]);

        $response = $this->postJson('/api/v1/auth/magic-link/verify', [
            'token' => $tokenValue,
        ]);

        $response->assertStatus(401);
    }

    public function test_verify_magic_link_fails_with_used_token(): void
    {
        $user = User::factory()->create();

        $tokenValue = $this->createMagicLinkForUser($user);

        $this->postJson('/api/v1/auth/magic-link/verify', ['token' => $tokenValue]);

        $response = $this->postJson('/api/v1/auth/magic-link/verify', [
            'token' => $tokenValue,
        ]);

        $response->assertStatus(401);
    }

    public function test_verify_magic_link_fails_for_deactivated_user(): void
    {
        $user = User::factory()->create(['is_active' => false]);

        $tokenValue = $this->createMagicLinkForUser($user);

        $response = $this->postJson('/api/v1/auth/magic-link/verify', [
            'token' => $tokenValue,
        ]);

        $response->assertStatus(401);
    }

    public function test_send_magic_link_is_rate_limited(): void
    {
        $user = User::factory()->create();

        for ($i = 0; $i < 3; $i++) {
            $this->postJson('/api/v1/auth/magic-link/send', [
                'email' => $user->email,
            ]);
        }

        $response = $this->postJson('/api/v1/auth/magic-link/send', [
            'email' => $user->email,
        ]);

        $response->assertStatus(429);
    }

    private function createMagicLinkForUser(User $user): string
    {
        $tokenValue = \Illuminate\Support\Str::random(64);

        MagicLink::create([
            'user_id' => $user->id,
            'token' => hash('sha256', $tokenValue),
            'expires_at' => Carbon::now()->addMinutes(15),
        ]);

        return $tokenValue;
    }
}
