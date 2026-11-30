<?php

namespace Fynduck\LoginSecurity\Listeners;

use Fynduck\LoginSecurity\AccountAlert;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Auth\Events\Login;

/**
 * The owner signed in, so they have the password: the account's alert
 * (AccountAlert) ends. SessionGuard fires Login; an app with its own
 * sign-in fires it after a fresh sign-in.
 */
class EndAccountAlert
{
    public function __construct(private readonly AccountAlert $accountAlert) {}

    public function handle(Login $event): void
    {
        if (! LoginSecurity::isEnabled()) {
            return;
        }

        $this->accountAlert->clear($event->user->getAuthIdentifier());
    }
}
