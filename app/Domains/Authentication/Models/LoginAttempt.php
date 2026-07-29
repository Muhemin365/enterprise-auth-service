<?php

declare(strict_types=1);

namespace Domain\Authentication\Models;

use Domain\Shared\Models\BaseModel;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class LoginAttempt extends BaseModel
{
    public $incrementing = true;
    protected $keyType = 'int';
    public $timestamps = false;

    protected $table = 'login_attempts';

    protected $fillable = [
        'user_id',
        'email',
        'ip_address',
        'user_agent',
        'success',
        'failure_reason',
        'attempted_at',
    ];

    protected function casts(): array
    {
        return [
            'success' => 'boolean',
            'attempted_at' => 'datetime',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(\App\Models\User::class);
    }
}
