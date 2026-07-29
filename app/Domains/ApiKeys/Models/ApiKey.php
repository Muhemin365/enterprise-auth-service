<?php

declare(strict_types=1);

namespace Domain\ApiKeys\Models;

use Domain\Shared\Models\BaseModel;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ApiKey extends BaseModel
{
    public $incrementing = true;
    protected $keyType = 'int';

    protected $table = 'api_keys';

    protected $fillable = [
        'user_id',
        'name',
        'key',
        'key_prefix',
        'last_used_at',
        'expires_at',
        'revoked_at',
        'permissions',
    ];

    protected $hidden = [
        'key',
    ];

    protected function casts(): array
    {
        return [
            'last_used_at' => 'datetime',
            'expires_at' => 'datetime',
            'revoked_at' => 'datetime',
            'permissions' => 'array',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(\App\Models\User::class);
    }

    public function isExpired(): bool
    {
        return $this->expires_at !== null && $this->expires_at->isPast();
    }

    public function isRevoked(): bool
    {
        return $this->revoked_at !== null;
    }

    public function isValid(): bool
    {
        return !$this->isRevoked() && !$this->isExpired();
    }
}
