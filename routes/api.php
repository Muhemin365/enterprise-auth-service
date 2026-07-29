<?php

use Illuminate\Support\Facades\Route;

Route::prefix('v1')->group(function (): void {
    // Health check
    Route::get('health', function (): array {
        return [
            'status' => 'healthy',
            'timestamp' => now()->toIso8601String(),
        ];
    });
});
