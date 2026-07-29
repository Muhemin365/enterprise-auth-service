<?php

declare(strict_types=1);

namespace Domain\MFA\Services;

use App\Models\User;
use Domain\MFA\Models\BackupCode;
use Domain\MFA\Models\MFASetting;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;
use PragmaRX\Google2FA\Google2FA;
use Symfony\Component\HttpKernel\Exception\HttpException;

class MfaService
{
    private const MFA_CHALLENGE_CACHE_PREFIX = 'mfa_challenge_';
    private const MFA_CHALLENGE_TTL_MINUTES = 15;
    private const BACKUP_CODE_COUNT = 8;

    public function __construct(
        private readonly Google2FA $google2fa,
    ) {}

    public function generateSecret(User $user): array
    {
        if ($this->hasMfaEnabled($user)) {
            throw new HttpException(400, 'MFA is already enabled for your account.');
        }

        $secret = $this->google2fa->generateSecretKey(32);

        $setting = MFASetting::updateOrCreate(
            ['user_id' => $user->id],
            [
                'secret' => $secret,
                'is_enabled' => false,
            ]
        );

        $qrCodeUrl = $this->google2fa->getQRCodeUrl(
            config('app.name'),
            $user->email,
            $secret
        );

        return [
            'secret' => $secret,
            'qr_code_url' => $qrCodeUrl,
            'setup_completed' => false,
        ];
    }

    public function enable(User $user, string $code): array
    {
        $setting = MFASetting::where('user_id', $user->id)->first();

        if (!$setting) {
            throw new HttpException(400, 'Please generate a secret first.');
        }

        if ($setting->is_enabled) {
            throw new HttpException(400, 'MFA is already enabled.');
        }

        if (!$this->verifyCode($setting->secret, $code)) {
            throw new HttpException(422, 'Invalid verification code.');
        }

        $setting->update([
            'is_enabled' => true,
            'last_verified_at' => Carbon::now(),
        ]);

        $backupCodes = $this->generateBackupCodes($setting);

        return [
            'backup_codes' => $backupCodes,
        ];
    }

    public function verify(User $user, string $code): bool
    {
        $setting = MFASetting::where('user_id', $user->id)->first();

        if (!$setting || !$setting->is_enabled) {
            return false;
        }

        if ($this->verifyCode($setting->secret, $code)) {
            $setting->update(['last_verified_at' => Carbon::now()]);
            return true;
        }

        if ($this->verifyBackupCode($setting, $code)) {
            $setting->update(['last_verified_at' => Carbon::now()]);
            return true;
        }

        return false;
    }

    public function disable(User $user, string $password): void
    {
        if (!password_verify($password, $user->password)) {
            throw new HttpException(422, 'Invalid password.');
        }

        $setting = MFASetting::where('user_id', $user->id)->first();

        if (!$setting) {
            throw new HttpException(400, 'MFA is not configured for your account.');
        }

        $setting->backupCodes()->delete();
        $setting->delete();
    }

    public function challenge(User $user): string
    {
        $identifier = Str::random(40);
        Cache::put(
            self::MFA_CHALLENGE_CACHE_PREFIX . $identifier,
            ['user_id' => $user->id, 'verified' => false],
            Carbon::now()->addMinutes(self::MFA_CHALLENGE_TTL_MINUTES)
        );

        return $identifier;
    }

    public function verifyChallenge(string $identifier, string $code): ?User
    {
        $cacheKey = self::MFA_CHALLENGE_CACHE_PREFIX . $identifier;
        $data = Cache::get($cacheKey);

        if (!$data) {
            throw new HttpException(401, 'MFA challenge expired or invalid.');
        }

        $user = User::find($data['user_id']);

        if (!$user) {
            throw new HttpException(401, 'User not found.');
        }

        if (!$this->verify($user, $code)) {
            return null;
        }

        Cache::put(
            $cacheKey,
            ['user_id' => $user->id, 'verified' => true],
            Carbon::now()->addMinutes(self::MFA_CHALLENGE_TTL_MINUTES)
        );

        return $user;
    }

    public function isChallengeVerified(string $identifier): bool
    {
        $data = Cache::get(self::MFA_CHALLENGE_CACHE_PREFIX . $identifier);
        return $data && ($data['verified'] ?? false) === true;
    }

    public function regenerateBackupCodes(User $user): array
    {
        $setting = MFASetting::where('user_id', $user->id)->first();

        if (!$setting || !$setting->is_enabled) {
            throw new HttpException(400, 'MFA is not enabled.');
        }

        $setting->backupCodes()->delete();

        return $this->generateBackupCodes($setting);
    }

    public function getBackupCodes(User $user): array
    {
        $setting = MFASetting::where('user_id', $user->id)->first();

        if (!$setting) {
            return [];
        }

        return $setting->backupCodes()
            ->get()
            ->map(function (BackupCode $backupCode) {
                return [
                    'id' => $backupCode->id,
                    'used' => $backupCode->isUsed(),
                    'used_at' => $backupCode->used_at,
                ];
            })
            ->toArray();
    }

    public function hasMfaEnabled(User $user): bool
    {
        $setting = MFASetting::where('user_id', $user->id)->first();

        return $setting !== null && $setting->is_enabled;
    }

    public function hasMfaConfigured(User $user): bool
    {
        return MFASetting::where('user_id', $user->id)->exists();
    }

    public function getMfaStatus(User $user): array
    {
        $setting = MFASetting::where('user_id', $user->id)->first();

        return [
            'enabled' => $setting?->is_enabled ?? false,
            'configured' => $setting !== null,
            'last_verified_at' => $setting?->last_verified_at,
            'created_at' => $setting?->created_at,
        ];
    }

    private function verifyCode(string $secret, string $code): bool
    {
        try {
            return $this->google2fa->verifyKey($secret, $code, 2);
        } catch (\Exception $e) {
            return false;
        }
    }

    private function verifyBackupCode(MFASetting $setting, string $code): bool
    {
        $hashedCode = hash('sha256', $code);

        $backupCode = BackupCode::where('mfa_setting_id', $setting->id)
            ->where('code', $hashedCode)
            ->whereNull('used_at')
            ->first();

        if (!$backupCode) {
            return false;
        }

        $backupCode->update(['used_at' => Carbon::now()]);

        return true;
    }

    private function generateBackupCodes(MFASetting $setting): array
    {
        $codes = [];
        $plainCodes = [];

        for ($i = 0; $i < self::BACKUP_CODE_COUNT; $i++) {
            $plainCode = strtoupper(implode('-', [
                Str::random(4),
                Str::random(4),
                Str::random(4),
            ]));

            BackupCode::create([
                'mfa_setting_id' => $setting->id,
                'code' => hash('sha256', $plainCode),
            ]);

            $plainCodes[] = $plainCode;
            $codes[] = [
                'code' => $plainCode,
                'used' => false,
            ];
        }

        return $codes;
    }
}
