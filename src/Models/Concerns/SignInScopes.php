<?php

namespace Fynduck\LoginSecurity\Models\Concerns;

use Fynduck\LoginSecurity\Models\SignIn;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;

/**
 * Query scopes of a SignIn.
 */
trait SignInScopes
{
    /**
     * The account's sign-ins before the given one that the owner did not
     * deny: what a new device, IP or country is measured against.
     *
     * @param  Builder<static>  $query
     */
    #[Scope]
    protected function earlierThan(Builder $query, SignIn $signIn): void
    {
        $query
            ->where('user_id', $signIn->user_id)
            ->whereKeyNot($signIn->getKey())
            ->where('created_at', '<=', $signIn->created_at)
            ->whereNull('denied_at');
    }
}
