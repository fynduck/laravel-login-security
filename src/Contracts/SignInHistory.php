<?php

namespace Fynduck\LoginSecurity\Contracts;

/**
 * Whether an account has signed in from an IP before. A new IP gets the
 * tighter limits (Rules\NewIpGuessingPassword, and the app's own rate
 * limiter if it asks). The default, Defaults\EveryIpIsNew, knows no
 * history; an app that keeps one binds its own.
 */
interface SignInHistory
{
    /**
     * Matches the email as the sign-in looks it up.
     */
    public function isKnownIpAddressForEmail(string $email, string $ipAddress): bool;

    public function isKnownIpAddressForUser(int|string $userId, string $ipAddress): bool;
}
