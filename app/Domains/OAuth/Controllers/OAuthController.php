<?php

declare(strict_types=1);

namespace Domain\OAuth\Controllers;

use Domain\OAuth\Services\OAuthService;
use Domain\Shared\Controllers\BaseApiController;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class OAuthController extends BaseApiController
{
    public function __construct(
        private readonly OAuthService $oauthService,
    ) {}

    public function redirect(string $provider): JsonResponse
    {
        $result = $this->oauthService->getRedirectUrl($provider);

        return $this->success(data: $result);
    }

    public function callback(string $provider): JsonResponse
    {
        $authResponse = $this->oauthService->handleCallback($provider);

        return $this->success(
            data: $authResponse->toArray(),
            message: "Authenticated with {$provider} successfully.",
        );
    }

    public function linkRedirect(Request $request, string $provider): JsonResponse
    {
        $user = $request->user();
        $result = $this->oauthService->getLinkRedirectUrl($provider, $user);

        return $this->success(data: $result);
    }

    public function linkCallback(Request $request, string $provider): JsonResponse
    {
        $request->validate(['link_token' => ['required', 'string', 'size:40']]);

        $authResponse = $this->oauthService->handleLinkCallback(
            $provider,
            $request->input('link_token'),
            $request->user(),
        );

        return $this->success(
            data: $authResponse->toArray(),
            message: "{$provider} account linked successfully.",
        );
    }

    public function accounts(Request $request): JsonResponse
    {
        $accounts = $this->oauthService->getLinkedAccounts($request->user());

        return $this->success(data: ['accounts' => $accounts]);
    }

    public function unlink(Request $request, string $provider): JsonResponse
    {
        $this->oauthService->unlinkAccount($request->user(), $provider);

        return $this->success(message: "{$provider} account unlinked successfully.");
    }

    public function providers(): JsonResponse
    {
        $providers = $this->oauthService->getSupportedProviders();

        return $this->success(data: ['providers' => $providers]);
    }
}
