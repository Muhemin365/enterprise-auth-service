<?php

use Domain\Authentication\Controllers\AuthController;
use Domain\Authentication\Controllers\MagicLinkController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v1/auth')->group(function (): void {
    Route::post('register', [AuthController::class, 'register']);
    Route::post('login', [AuthController::class, 'login']);
    Route::post('refresh-token', [AuthController::class, 'refreshToken']);

    Route::post('forgot-password', [AuthController::class, 'sendPasswordResetLink']);
    Route::post('reset-password', [AuthController::class, 'resetPassword']);

    Route::post('magic-link/send', [MagicLinkController::class, 'send']);
    Route::post('magic-link/verify', [MagicLinkController::class, 'verify']);

    Route::middleware('jwt.auth')->group(function (): void {
        Route::post('logout', [AuthController::class, 'logout']);
        Route::get('me', [AuthController::class, 'me']);

        Route::get('email/verify/{id}/{hash}', [AuthController::class, 'verifyEmail'])
            ->name('verification.verify');
        Route::post('email/resend', [AuthController::class, 'resendVerificationEmail'])
            ->name('verification.resend');
    });
});
