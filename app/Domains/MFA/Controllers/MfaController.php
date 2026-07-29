<?php

declare(strict_types=1);

namespace Domain\MFA\Controllers;

use Domain\MFA\Requests\DisableMfaRequest;
use Domain\MFA\Requests\EnableMfaRequest;
use Domain\MFA\Requests\MfaChallengeRequest;
use Domain\MFA\Requests\VerifyMfaRequest;
use Domain\MFA\Services\MfaService;
use Domain\Shared\Controllers\BaseApiController;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class MfaController extends BaseApiController
{
    public function __construct(
        private readonly MfaService $mfaService,
    ) {}

    public function status(Request $request): JsonResponse
    {
        $user = $request->user();
        $status = $this->mfaService->getMfaStatus($user);

        return $this->success(data: $status);
    }

    public function generateSecret(Request $request): JsonResponse
    {
        $user = $request->user();
        $result = $this->mfaService->generateSecret($user);

        return $this->success(data: $result);
    }

    public function enable(EnableMfaRequest $request): JsonResponse
    {
        $user = $request->user();
        $result = $this->mfaService->enable($user, $request->input('code'));

        return $this->success(
            data: $result,
            message: 'MFA has been enabled successfully. Save your backup codes in a safe place.',
        );
    }

    public function verify(VerifyMfaRequest $request): JsonResponse
    {
        $user = $request->user();
        $valid = $this->mfaService->verify($user, $request->input('code'));

        if (!$valid) {
            return $this->error('Invalid verification code.', 422);
        }

        return $this->success(message: 'Verification successful.');
    }

    public function disable(DisableMfaRequest $request): JsonResponse
    {
        $user = $request->user();
        $this->mfaService->disable($user, $request->input('password'));

        return $this->success(message: 'MFA has been disabled.');
    }

    public function challenge(MfaChallengeRequest $request): JsonResponse
    {
        $result = $this->mfaService->verifyChallenge(
            $request->input('identifier'),
            $request->input('code'),
        );

        if (!$result) {
            return $this->error('Invalid MFA code.', 422);
        }

        return $this->success(message: 'MFA challenge verified.');
    }

    public function backupCodes(Request $request): JsonResponse
    {
        $user = $request->user();
        $codes = $this->mfaService->getBackupCodes($user);

        return $this->success(data: ['codes' => $codes]);
    }

    public function regenerateBackupCodes(Request $request): JsonResponse
    {
        $user = $request->user();
        $codes = $this->mfaService->regenerateBackupCodes($user);

        return $this->success(data: ['codes' => $codes]);
    }

    public function loginChallenge(Request $request): JsonResponse
    {
        $user = $request->user();

        if (!$this->mfaService->hasMfaEnabled($user)) {
            return $this->error('MFA is not enabled for your account.', 400);
        }

        $identifier = $this->mfaService->challenge($user);

        return $this->success(data: [
            'identifier' => $identifier,
            'expires_in' => 900,
        ], message: 'MFA challenge initiated. Please verify with your authenticator app.');
    }
}
