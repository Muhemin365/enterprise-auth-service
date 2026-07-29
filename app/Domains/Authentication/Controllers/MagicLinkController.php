<?php

declare(strict_types=1);

namespace Domain\Authentication\Controllers;

use Domain\Authentication\Services\MagicLinkService;
use Domain\Shared\Controllers\BaseApiController;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class MagicLinkController extends BaseApiController
{
    public function __construct(
        private readonly MagicLinkService $magicLinkService,
    ) {}

    public function send(Request $request): JsonResponse
    {
        $request->validate([
            'email' => ['required', 'email'],
        ]);

        $this->magicLinkService->send(
            email: $request->input('email'),
            ipAddress: $request->ip() ?? 'unknown',
            userAgent: $request->userAgent(),
        );

        return $this->success(
            message: 'If the email exists in our system, a magic link has been sent.',
        );
    }

    public function verify(Request $request): JsonResponse
    {
        $request->validate([
            'token' => ['required', 'string'],
        ]);

        $authResponse = $this->magicLinkService->verify(
            tokenValue: $request->input('token'),
            ipAddress: $request->ip() ?? 'unknown',
        );

        return $this->success(
            data: $authResponse->toArray(),
            message: 'Authenticated successfully.',
        );
    }
}
