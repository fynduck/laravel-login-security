<?php

namespace Fynduck\LoginSecurity\Models\Concerns;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\MassPrunable;

/**
 * Table, pruning and location of a SignIn. MassPrunable is pulled in here
 * so that its prunable() stub yields to the one below instead of colliding
 * with it in the model.
 */
trait SignInHelpers
{
    use MassPrunable;

    public function getTable(): string
    {
        return (string) config('login-security.tables.sign_ins', 'sign_ins');
    }

    /**
     * Sign-ins older than login-security.sign_in_retention_days.
     *
     * @return Builder<static>
     */
    public function prunable(): Builder
    {
        return static::query()->where('created_at', '<', now()->subDays((int) config('login-security.sign_in_retention_days', 365)));
    }

    public function hasCoordinates(): bool
    {
        return $this->latitude !== null && $this->longitude !== null;
    }

    /**
     * "Chisinau, MD", "MD", or null when the location is unknown.
     */
    public function place(): ?string
    {
        if ($this->country_code === null) {
            return null;
        }

        return $this->city !== null ? "{$this->city}, {$this->country_code}" : $this->country_code;
    }
}
