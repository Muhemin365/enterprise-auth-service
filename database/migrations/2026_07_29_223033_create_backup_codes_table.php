<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('backup_codes', function (Blueprint $table) {
            $table->id();
            $table->foreignId('mfa_setting_id')->constrained()->cascadeOnDelete();
            $table->string('code');
            $table->timestamp('used_at')->nullable();
            $table->timestamps();

            $table->index('mfa_setting_id');
            $table->index('used_at');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('backup_codes');
    }
};
