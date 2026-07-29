<?php

declare(strict_types=1);

use Domain\OAuth\Controllers\OAuthController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v1/oauth')->group(function () {
    Route::get('providers', [OAuthController::class, 'providers']);
    Route::get('{provider}/redirect', [OAuthController::class, 'redirect']);
    Route::get('{provider}/callback', [OAuthController::class, 'callback']);

    Route::middleware('jwt.auth')->group(function () {
        Route::get('accounts', [OAuthController::class, 'accounts']);
        Route::get('{provider}/link', [OAuthController::class, 'linkRedirect']);
        Route::get('{provider}/link/callback', [OAuthController::class, 'linkCallback']);
        Route::delete('{provider}/unlink', [OAuthController::class, 'unlink']);
    });
});
