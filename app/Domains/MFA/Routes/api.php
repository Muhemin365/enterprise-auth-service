<?php

declare(strict_types=1);

use Domain\MFA\Controllers\MfaController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v1')->group(function () {
    Route::post('mfa/challenge', [MfaController::class, 'challenge']);

    Route::middleware('jwt.auth')->group(function () {
        Route::get('mfa/status', [MfaController::class, 'status']);
        Route::post('mfa/generate-secret', [MfaController::class, 'generateSecret']);
        Route::post('mfa/enable', [MfaController::class, 'enable']);
        Route::post('mfa/verify', [MfaController::class, 'verify']);
        Route::post('mfa/disable', [MfaController::class, 'disable']);
        Route::get('mfa/backup-codes', [MfaController::class, 'backupCodes']);
        Route::post('mfa/backup-codes/regenerate', [MfaController::class, 'regenerateBackupCodes']);
        Route::post('mfa/login-challenge', [MfaController::class, 'loginChallenge']);
    });
});
