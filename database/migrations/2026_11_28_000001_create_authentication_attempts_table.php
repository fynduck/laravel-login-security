<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\ForeignIdColumnDefinition;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    /**
     * Failed sign-ins only, with what HTTP tells about the client. A
     * password, code or token is never stored; rows are pruned after
     * login-security.retention_days. `user_id` follows
     * login-security.user_key_type.
     */
    public function up(): void
    {
        Schema::create(config('login-security.tables.authentication_attempts', 'authentication_attempts'), function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('type', 32);
            $table->string('outcome', 16);
            $table->string('reason', 64);
            $table->string('email')->nullable();
            $this->userKeyColumn($table, 'user_id')->nullable()->constrained($this->usersTable())->nullOnDelete();
            $table->string('ip_address', 45)->nullable();
            $table->string('forwarded_for', 512)->nullable();
            $table->string('user_agent', 512)->nullable();
            $table->string('accept_language', 255)->nullable();
            $table->string('referer', 512)->nullable();
            $table->string('origin', 255)->nullable();
            $table->string('method', 10);
            $table->string('path', 255);
            $table->string('correlation_id', 64)->nullable();
            $table->timestamp('created_at');

            $table->index(['ip_address', 'created_at']);
            $table->index(['email', 'created_at']);
            $table->index(['user_id', 'created_at']);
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
        Schema::dropIfExists(config('login-security.tables.authentication_attempts', 'authentication_attempts'));
    }
};
