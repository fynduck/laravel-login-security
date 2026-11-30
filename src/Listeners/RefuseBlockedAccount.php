<?php

namespace Fynduck\LoginSecurity\Listeners;

use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Fynduck\LoginSecurity\Exceptions\AccountBlocked;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Auth\Events\Validated;

/**
 * A blocked account is refused once its credentials check out: the guard
 * fires Validated (SessionGuard::attempt() does; an app with its own
 * sign-in fires it before it issues anything), and this throws
 * AccountBlocked. Fired only after the password matched, so the refusal
 * never tells a stranger that an account exists.
 */
class RefuseBlockedAccount
{
    /**
     * @throws AccountBlocked
     */
    public function handle(Validated $event): void
    {
        if (! LoginSecurity::isEnabled()) {
            return;
        }

        $isBlocked = LoginSecurity::accessBlockModel()::query()
            ->active()
            ->where('type', AccessBlockType::User)
            ->where('user_id', $event->user->getAuthIdentifier())
            ->exists();

        if ($isBlocked) {
            throw new AccountBlocked;
        }
    }
}
