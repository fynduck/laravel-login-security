<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\ForeignIdColumnDefinition;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    /**
     * IP and account blocks with their full history: unblocking closes a
     * row (unblocked_at / unblocked_by), it never deletes it. The account
     * columns follow login-security.user_key_type.
     */
    public function up(): void
    {
        Schema::create(config('login-security.tables.access_blocks', 'access_blocks'), function (Blueprint $table): void {
            $usersTable = $this->usersTable();

            $table->ulid('id')->primary();
            $table->string('type', 16);
            $table->string('ip_address', 45)->nullable();
            $this->userKeyColumn($table, 'user_id')->nullable()->constrained($usersTable)->cascadeOnDelete();
            $table->string('source', 16);
            $table->string('reason', 255)->nullable();
            $this->userKeyColumn($table, 'blocked_by')->nullable()->constrained($usersTable)->nullOnDelete();
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('unblocked_at')->nullable();
            $this->userKeyColumn($table, 'unblocked_by')->nullable()->constrained($usersTable)->nullOnDelete();
            $table->timestamps();

            $table->index(['type', 'ip_address']);
            $table->index(['type', 'user_id']);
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
        Schema::dropIfExists(config('login-security.tables.access_blocks', 'access_blocks'));
    }
};
