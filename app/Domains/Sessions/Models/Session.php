<?php

declare(strict_types=1);

namespace Domain\Sessions\Models;

use Domain\Shared\Models\BaseModel;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Session extends BaseModel
{
    public $incrementing = true;
    protected $keyType = 'int';
    public $timestamps = false;

    protected $table = 'sessions';

    protected $fillable = [
        'id',
        'user_id',
        'ip_address',
        'user_agent',
        'device_name',
        'device_type',
        'browser',
        'platform',
        'is_current',
        'payload',
        'last_activity',
    ];

    protected function casts(): array
    {
        return [
            'is_current' => 'boolean',
            'last_activity' => 'integer',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(\App\Models\User::class);
    }
}
