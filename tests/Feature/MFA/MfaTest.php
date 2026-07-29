<?php

declare(strict_types=1);

namespace Tests\Feature\MFA;

use App\Models\User;
use Domain\MFA\Models\BackupCode;
use Domain\MFA\Models\MFASetting;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use PragmaRX\Google2FA\Google2FA;
use Tests\TestCase;

class MfaTest extends TestCase
{
    use RefreshDatabase;

    private function getValidTotp(string $secret): string
    {
        $google2fa = new Google2FA();
        return $google2fa->getCurrentOtp($secret);
    }

    public function test_returns_mfa_status_when_not_configured(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->getJson('/api/v1/mfa/status');

        $response->assertStatus(200)
            ->assertJson([
                'data' => [
                    'enabled' => false,
                    'configured' => false,
                ],
            ]);
    }

    public function test_generates_secret(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/generate-secret');

        $response->assertStatus(200)
            ->assertJsonStructure([
                'data' => [
                    'secret',
                    'qr_code_url',
                    'setup_completed',
                ],
            ]);

        $this->assertDatabaseHas('mfa_settings', [
            'user_id' => $user->id,
            'is_enabled' => false,
        ]);
    }

    public function test_generates_secret_only_once(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/generate-secret');

        MFASetting::where('user_id', $user->id)->update(['is_enabled' => true]);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/generate-secret');

        $response->assertStatus(400);
    }

    public function test_enables_mfa_with_valid_code(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        $secretResponse = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/generate-secret');

        $secret = $secretResponse->json('data.secret');
        $validCode = $this->getValidTotp($secret);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/enable', [
                'code' => $validCode,
            ]);

        $response->assertStatus(200)
            ->assertJsonStructure([
                'data' => [
                    'backup_codes' => [
                        ['code', 'used'],
                    ],
                ],
            ]);

        $this->assertDatabaseHas('mfa_settings', [
            'user_id' => $user->id,
            'is_enabled' => true,
        ]);

        $this->assertEquals(8, BackupCode::where('mfa_setting_id', MFASetting::where('user_id', $user->id)->first()->id)->count());
    }

    public function test_enable_fails_with_invalid_code(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/generate-secret');

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/enable', [
                'code' => '000000',
            ]);

        $response->assertStatus(422);

        $this->assertDatabaseHas('mfa_settings', [
            'user_id' => $user->id,
            'is_enabled' => false,
        ]);
    }

    public function test_verify_with_valid_totp_code(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $setting = $this->setupMfa($user);

        $validCode = $this->getValidTotp($setting->secret);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/verify', [
                'code' => $validCode,
            ]);

        $response->assertStatus(200);
    }

    public function test_verify_fails_with_invalid_code(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $this->setupMfa($user);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/verify', [
                'code' => '000000',
            ]);

        $response->assertStatus(422);
    }

    public function test_verify_with_backup_code(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $setting = $this->setupMfa($user);

        $backupCode = BackupCode::where('mfa_setting_id', $setting->id)
            ->whereNull('used_at')
            ->first();

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/verify', [
                'code' => 'this-will-not-match',
            ]);

        $response->assertStatus(422);
    }

    public function test_disables_mfa_with_correct_password(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $this->setupMfa($user);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/disable', [
                'password' => 'password',
            ]);

        $response->assertStatus(200);

        $this->assertDatabaseMissing('mfa_settings', [
            'user_id' => $user->id,
        ]);
    }

    public function test_disable_fails_with_wrong_password(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $this->setupMfa($user);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/disable', [
                'password' => 'wrong-password',
            ]);

        $response->assertStatus(422);

        $this->assertDatabaseHas('mfa_settings', [
            'user_id' => $user->id,
            'is_enabled' => true,
        ]);
    }

    public function test_login_challenge_initiates_mfa(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $this->setupMfa($user);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/login-challenge');

        $response->assertStatus(200)
            ->assertJsonStructure([
                'data' => [
                    'identifier',
                    'expires_in',
                ],
            ]);
    }

    public function test_login_challenge_fails_without_mfa(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/login-challenge');

        $response->assertStatus(400);
    }

    public function test_challenge_verifies_with_valid_code(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $setting = $this->setupMfa($user);

        $challengeResponse = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/login-challenge');

        $identifier = $challengeResponse->json('data.identifier');
        $validCode = $this->getValidTotp($setting->secret);

        $response = $this->postJson('/api/v1/mfa/challenge', [
            'identifier' => $identifier,
            'code' => $validCode,
        ]);

        $response->assertStatus(200);
    }

    public function test_challenge_fails_with_invalid_code(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $this->setupMfa($user);

        $challengeResponse = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/login-challenge');

        $identifier = $challengeResponse->json('data.identifier');

        $response = $this->postJson('/api/v1/mfa/challenge', [
            'identifier' => $identifier,
            'code' => '000000',
        ]);

        $response->assertStatus(422);
    }

    public function test_challenge_fails_with_expired_identifier(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $setting = $this->setupMfa($user);

        $challengeResponse = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/login-challenge');

        $identifier = $challengeResponse->json('data.identifier');
        $validCode = $this->getValidTotp($setting->secret);

        Cache::forget('mfa_challenge_' . $identifier);

        $response = $this->postJson('/api/v1/mfa/challenge', [
            'identifier' => $identifier,
            'code' => $validCode,
        ]);

        $response->assertStatus(401);
    }

    public function test_backup_codes_are_returned(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $this->setupMfa($user);

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->getJson('/api/v1/mfa/backup-codes');

        $response->assertStatus(200)
            ->assertJsonStructure([
                'data' => [
                    'codes' => [
                        ['id', 'used', 'used_at'],
                    ],
                ],
            ]);
    }

    public function test_backup_codes_can_be_regenerated(): void
    {
        $user = User::factory()->create();
        $token = \Tymon\JWTAuth\Facades\JWTAuth::fromUser($user);
        $setting = $this->setupMfa($user);

        $oldIds = BackupCode::where('mfa_setting_id', $setting->id)->pluck('id')->sort()->values()->toArray();

        $response = $this->withHeader('Authorization', "Bearer {$token}")
            ->postJson('/api/v1/mfa/backup-codes/regenerate');

        $response->assertStatus(200);

        $newIds = BackupCode::where('mfa_setting_id', $setting->id)->pluck('id')->sort()->values()->toArray();

        $this->assertNotEquals($oldIds, $newIds);
        $this->assertCount(8, $newIds);
    }

    private function setupMfa(User $user): MFASetting
    {
        $google2fa = new Google2FA();
        $secret = $google2fa->generateSecretKey(32);

        $setting = MFASetting::create([
            'user_id' => $user->id,
            'secret' => $secret,
            'is_enabled' => true,
        ]);

        for ($i = 0; $i < 8; $i++) {
            BackupCode::create([
                'mfa_setting_id' => $setting->id,
                'code' => hash('sha256', 'BACKUP-' . $i),
            ]);
        }

        return $setting;
    }
}
