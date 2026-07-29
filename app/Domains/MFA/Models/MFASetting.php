<?php

declare(strict_types=1);

namespace Domain\MFA\Models;

use Domain\Shared\Models\BaseModel;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class MFASetting extends BaseModel
{
    public $incrementing = true;
    protected $keyType = 'int';

    protected $table = 'mfa_settings';

    protected $fillable = [
        'user_id',
        'secret',
        'is_enabled',
        'last_verified_at',
    ];

    protected $hidden = [
        'secret',
    ];

    protected function casts(): array
    {
        return [
            'is_enabled' => 'boolean',
            'last_verified_at' => 'datetime',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(\App\Models\User::class);
    }

    public function backupCodes(): HasMany
    {
        return $this->hasMany(BackupCode::class, 'mfa_setting_id');
    }
}
