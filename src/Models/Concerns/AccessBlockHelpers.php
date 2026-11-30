<?php

namespace Fynduck\LoginSecurity\Models\Concerns;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Date;

/**
 * Table, state of an AccessBlock and lifting it.
 */
trait AccessBlockHelpers
{
    public function getTable(): string
    {
        return (string) config('login-security.tables.access_blocks', 'access_blocks');
    }

    public function isActive(): bool
    {
        return $this->unblocked_at === null && ($this->expires_at === null || $this->expires_at->isFuture());
    }

    /**
     * One of active, unblocked, expired — a lifted block reads as unblocked
     * even when it would have expired since.
     */
    public function status(): string
    {
        if ($this->unblocked_at !== null) {
            return 'unblocked';
        }

        return $this->isActive() ? 'active' : 'expired';
    }

    /**
     * Lift the block. A block that is already lifted or expired is left as
     * it ended, so the history keeps how it really stopped.
     */
    public function unblock(?Authenticatable $unblockedBy = null): void
    {
        if (! $this->isActive()) {
            return;
        }

        $this->update(['unblocked_at' => Date::now(), 'unblocked_by' => $unblockedBy?->getAuthIdentifier()]);
    }
}
