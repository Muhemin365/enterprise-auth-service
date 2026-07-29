<?php

declare(strict_types=1);

namespace Domain\MFA\Models;

use Domain\Shared\Models\BaseModel;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class BackupCode extends BaseModel
{
    public $incrementing = true;
    protected $keyType = 'int';

    protected $table = 'backup_codes';

    protected $fillable = [
        'mfa_setting_id',
        'code',
        'used_at',
    ];

    protected $hidden = [
        'code',
    ];

    protected function casts(): array
    {
        return [
            'used_at' => 'datetime',
        ];
    }

    public function mfaSetting(): BelongsTo
    {
        return $this->belongsTo(MFASetting::class, 'mfa_setting_id');
    }

    public function isUsed(): bool
    {
        return $this->used_at !== null;
    }
}
