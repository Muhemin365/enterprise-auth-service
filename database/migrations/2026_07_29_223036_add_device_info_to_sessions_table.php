<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('sessions', function (Blueprint $table) {
            $table->string('device_name', 255)->nullable()->after('user_agent');
            $table->string('device_type', 50)->nullable()->after('device_name');
            $table->string('browser', 100)->nullable()->after('device_type');
            $table->string('platform', 100)->nullable()->after('browser');
            $table->boolean('is_current')->default(false)->after('platform');
        });
    }

    public function down(): void
    {
        Schema::table('sessions', function (Blueprint $table) {
            $table->dropColumn(['device_name', 'device_type', 'browser', 'platform', 'is_current']);
        });
    }
};
