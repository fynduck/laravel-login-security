<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\ForeignIdColumnDefinition;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    /**
     * Successful sign-ins with their device and location, and how
     * suspicious each was. The account columns follow
     * login-security.user_key_type; rows are pruned after
     * login-security.sign_in_retention_days.
     */
    public function up(): void
    {
        Schema::create(config('login-security.tables.sign_ins', 'sign_ins'), function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $this->userKeyColumn($table, 'user_id')->constrained($this->usersTable())->cascadeOnDelete();
            $table->string('ip_address', 45)->nullable();
            $table->string('user_agent', 512)->nullable();
            $table->string('device', 128)->nullable();
            $table->string('country_code', 2)->nullable();
            $table->string('city', 128)->nullable();
            $table->decimal('latitude', 9, 6)->nullable();
            $table->decimal('longitude', 9, 6)->nullable();
            $table->unsignedTinyInteger('risk_score')->default(0);
            $table->string('risk_level', 16)->default('low');
            $table->json('reasons')->nullable();
            $table->timestamp('notified_at')->nullable();
            $table->timestamp('denied_at')->nullable();
            $table->timestamp('created_at');

            $table->index(['user_id', 'created_at']);
            $table->index(['user_id', 'ip_address']);
            $table->index('created_at');
        });
    }

    /**
     * A column holding a user key, of login-security.user_key_type. Kept in
     * the migration, so it runs even after the package is removed.
     */
    private function userKeyColumn(Blueprint $table, string $column): ForeignIdColumnDefinition
    {
        return match (config('login-security.user_key_type', 'ulid')) {
            'ulid'  => $table->foreignUlid($column),
            'uuid'  => $table->foreignUuid($column),
            'id'    => $table->foreignId($column),
            default => throw new InvalidArgumentException('login-security.user_key_type must be ulid, uuid or id.'),
        };
    }

    private function usersTable(): string
    {
        $userModel = config('login-security.models.user') ?? config('auth.providers.users.model');

        return (new $userModel)->getTable();
    }

    public function down(): void
    {
        Schema::dropIfExists(config('login-security.tables.sign_ins', 'sign_ins'));
    }
};
