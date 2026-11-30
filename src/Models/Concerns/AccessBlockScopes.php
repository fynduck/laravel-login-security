<?php

namespace Fynduck\LoginSecurity\Models\Concerns;

use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;

/**
 * Query scopes of an AccessBlock.
 */
trait AccessBlockScopes
{
    /**
     * Blocks in force: not lifted and not run out.
     *
     * @param  Builder<static>  $query
     */
    #[Scope]
    protected function active(Builder $query): void
    {
        $query
            ->whereNull('unblocked_at')
            ->where(static fn (Builder $inner) => $inner->whereNull('expires_at')->orWhere('expires_at', '>', now()));
    }

    /**
     * Blocks on one IP address.
     *
     * @param  Builder<static>  $query
     */
    #[Scope]
    protected function onIpAddress(Builder $query, string $ipAddress): void
    {
        $query->where('type', AccessBlockType::Ip)->where('ip_address', $ipAddress);
    }
}
