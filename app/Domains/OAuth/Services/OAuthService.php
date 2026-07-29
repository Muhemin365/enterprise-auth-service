<?php

declare(strict_types=1);

namespace Domain\OAuth\Services;

use App\Models\User;
use Domain\Authentication\DTOs\AuthResponseDTO;
use Domain\Authentication\Services\TokenService;
use Domain\OAuth\DTOs\OAuthUserDTO;
use Domain\OAuth\Models\OAuthAccount;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Laravel\Socialite\Contracts\User as SocialiteUser;
use Laravel\Socialite\Facades\Socialite;
use Symfony\Component\HttpKernel\Exception\HttpException;

class OAuthService
{
    private const LINK_CACHE_PREFIX = 'oauth_link_';
    private const LINK_CACHE_TTL_MINUTES = 15;

    private const SUPPORTED_PROVIDERS = ['google', 'github', 'facebook', 'twitter', 'linkedin', 'gitlab', 'bitbucket'];

    public function __construct(
        private readonly TokenService $tokenService,
    ) {}

    public function getRedirectUrl(string $provider): array
    {
        $this->validateProvider($provider);

        $redirectUrl = Socialite::driver($provider)
            ->stateless()
            ->redirect()
            ->getTargetUrl();

        return [
            'provider' => $provider,
            'redirect_url' => $redirectUrl,
        ];
    }

    public function getLinkRedirectUrl(string $provider, User $user): array
    {
        $this->validateProvider($provider);

        $linkToken = Str::random(40);
        Cache::put(
            self::LINK_CACHE_PREFIX . $linkToken,
            ['user_id' => $user->id, 'provider' => $provider],
            now()->addMinutes(self::LINK_CACHE_TTL_MINUTES)
        );

        $redirectUrl = Socialite::driver($provider)
            ->stateless()
            ->redirect()
            ->getTargetUrl();

        return [
            'provider' => $provider,
            'redirect_url' => $redirectUrl,
            'link_token' => $linkToken,
        ];
    }

    public function handleCallback(string $provider): AuthResponseDTO
    {
        $this->validateProvider($provider);

        try {
            $socialiteUser = Socialite::driver($provider)->stateless()->user();
        } catch (\Exception $e) {
            throw new HttpException(400, "Failed to authenticate with {$provider}.");
        }

        $dto = OAuthUserDTO::fromSocialiteUser($provider, $socialiteUser);

        $existingAccount = $this->findAccount($dto);

        if ($existingAccount) {
            $this->updateAccountTokens($existingAccount, $dto);
            $user = $existingAccount->user;

            if (!$user->is_active) {
                throw new HttpException(403, 'Your account has been deactivated.');
            }

            $accessToken = $this->tokenService->createAccessToken($user);
            ['token' => $refreshToken] = $this->tokenService->createRefreshToken(
                $user,
                request()->ip() ?? 'unknown',
                request()->userAgent(),
            );

            return new AuthResponseDTO(
                accessToken: $accessToken,
                expiresIn: (int) config('jwt.ttl', 60) * 60,
                refreshToken: $refreshToken,
                user: $this->formatUserResponse($user),
            );
        }

        $user = User::where('email', $dto->email)->first();

        if ($user) {
            $this->linkAccount($user, $dto);
        } else {
            $user = $this->createUserFromOAuth($dto);
        }

        $accessToken = $this->tokenService->createAccessToken($user);
        ['token' => $refreshToken] = $this->tokenService->createRefreshToken(
            $user,
            request()->ip() ?? 'unknown',
            request()->userAgent(),
        );

        return new AuthResponseDTO(
            accessToken: $accessToken,
            expiresIn: (int) config('jwt.ttl', 60) * 60,
            refreshToken: $refreshToken,
            user: $this->formatUserResponse($user),
        );
    }

    public function handleLinkCallback(string $provider, string $linkToken, User $linkingUser): AuthResponseDTO
    {
        $this->validateProvider($provider);

        $cacheKey = self::LINK_CACHE_PREFIX . $linkToken;
        $data = Cache::get($cacheKey);

        if (!$data || $data['user_id'] !== $linkingUser->id || $data['provider'] !== $provider) {
            throw new HttpException(400, 'Invalid or expired link token.');
        }

        Cache::forget($cacheKey);

        try {
            $socialiteUser = Socialite::driver($provider)->stateless()->user();
        } catch (\Exception $e) {
            throw new HttpException(400, "Failed to authenticate with {$provider}.");
        }

        $dto = OAuthUserDTO::fromSocialiteUser($provider, $socialiteUser);
        $existingAccount = $this->findAccount($dto);

        if ($existingAccount && $existingAccount->user_id !== $linkingUser->id) {
            throw new HttpException(409, "This {$provider} account is already linked to another user.");
        }

        if ($existingAccount) {
            $this->updateAccountTokens($existingAccount, $dto);
        } else {
            $this->linkAccount($linkingUser, $dto);
        }

        $accessToken = $this->tokenService->createAccessToken($linkingUser);

        return new AuthResponseDTO(
            accessToken: $accessToken,
            expiresIn: (int) config('jwt.ttl', 60) * 60,
            refreshToken: '',
            user: $this->formatUserResponse($linkingUser),
        );
    }

    public function getLinkedAccounts(User $user): array
    {
        return $user->oauthAccounts()
            ->get()
            ->map(fn (OAuthAccount $account) => [
                'id' => $account->id,
                'provider' => $account->provider,
                'provider_email' => $account->provider_email,
                'avatar' => $account->avatar,
                'created_at' => $account->created_at,
                'token_expired' => $account->isTokenExpired(),
            ])
            ->toArray();
    }

    public function unlinkAccount(User $user, string $provider): void
    {
        $this->validateProvider($provider);

        $account = OAuthAccount::where('user_id', $user->id)
            ->where('provider', $provider)
            ->first();

        if (!$account) {
            throw new HttpException(404, "No linked {$provider} account found.");
        }

        $otherAccounts = OAuthAccount::where('user_id', $user->id)
            ->where('provider', '!=', $provider)
            ->count();

        $hasPassword = $user->password !== null && $user->password !== '';

        if (!$hasPassword && $otherAccounts === 0) {
            throw new HttpException(422, 'Cannot unlink your only authentication method. Set a password first.');
        }

        $account->delete();
    }

    public function getSupportedProviders(): array
    {
        $configured = [];
        foreach (self::SUPPORTED_PROVIDERS as $provider) {
            if ($this->isProviderConfigured($provider)) {
                $configured[] = $provider;
            }
        }

        return $configured;
    }

    public function isProviderConfigured(string $provider): bool
    {
        $config = config("services.{$provider}");
        return $config !== null && isset($config['client_id'], $config['client_secret']);
    }

    private function validateProvider(string $provider): void
    {
        if (!in_array($provider, self::SUPPORTED_PROVIDERS, true)) {
            throw new HttpException(400, "Provider '{$provider}' is not supported.");
        }

        if (!$this->isProviderConfigured($provider)) {
            throw new HttpException(400, "Provider '{$provider}' is not configured.");
        }
    }

    private function findAccount(OAuthUserDTO $dto): ?OAuthAccount
    {
        return OAuthAccount::where('provider', $dto->provider)
            ->where('provider_id', $dto->providerId)
            ->first();
    }

    private function updateAccountTokens(OAuthAccount $account, OAuthUserDTO $dto): void
    {
        $account->update([
            'token' => $dto->token,
            'refresh_token' => $dto->refreshToken,
            'token_expires_at' => $dto->tokenExpiresAt,
            'avatar' => $dto->avatar,
            'provider_email' => $dto->email,
        ]);
    }

    private function linkAccount(User $user, OAuthUserDTO $dto): void
    {
        $user->oauthAccounts()->create([
            'provider' => $dto->provider,
            'provider_id' => $dto->providerId,
            'provider_email' => $dto->email,
            'avatar' => $dto->avatar,
            'token' => $dto->token,
            'refresh_token' => $dto->refreshToken,
            'token_expires_at' => $dto->tokenExpiresAt,
        ]);
    }

    private function createUserFromOAuth(OAuthUserDTO $dto): User
    {
        return DB::transaction(function () use ($dto) {
            $password = Str::random(40);

            $user = User::create([
                'name' => $dto->name,
                'email' => $dto->email,
                'password' => $password,
                'email_verified_at' => now(),
            ]);

            $this->linkAccount($user, $dto);

            return $user;
        });
    }

    private function formatUserResponse(User $user): array
    {
        return [
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'email_verified' => $user->hasVerifiedEmail(),
            'roles' => $user->getRoleNames(),
            'permissions' => $user->getAllPermissions()->pluck('name'),
        ];
    }
}
