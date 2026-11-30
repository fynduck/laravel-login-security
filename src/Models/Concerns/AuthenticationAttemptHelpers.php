<?php

namespace Fynduck\LoginSecurity\Models\Concerns;

use BackedEnum;
use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\MassPrunable;

/**
 * Table, pruning and the kind of failure of an AuthenticationAttempt.
 * MassPrunable is pulled in here so that its prunable() stub yields to the
 * one below instead of colliding with it in the model.
 */
trait AuthenticationAttemptHelpers
{
    use MassPrunable;

    public function getTable(): string
    {
        return (string) config('login-security.tables.authentication_attempts', 'authentication_attempts');
    }

    /**
     * Attempts older than login-security.retention_days (`model:prune`).
     *
     * @return Builder<static>
     */
    public function prunable(): Builder
    {
        return static::query()->where('created_at', '<', now()->subDays((int) config('login-security.retention_days')));
    }

    /**
     * The sign-in step as a string, whether or not the app casts it to an enum.
     */
    public function typeValue(): string
    {
        $type = $this->type;

        return $type instanceof BackedEnum ? (string) $type->value : (string) $type;
    }

    /**
     * A wrong password for a given email — the guesses the per-account rules
     * count; 429s and other steps are left to the rate limiters.
     */
    public function isWrongPassword(): bool
    {
        return $this->typeValue() === LoginSecurity::PASSWORD_ATTEMPT_TYPE
            && $this->outcome === AuthenticationAttemptOutcome::Failed
            && $this->email !== null;
    }
}
