<?php

namespace Fynduck\LoginSecurity\Defaults;

use Fynduck\LoginSecurity\Contracts\SignInHistory;

/**
 * No sign-in history: every IP is new to every account, so the tight
 * new-IP rules always apply.
 */
class EveryIpIsNew implements SignInHistory
{
    public function isKnownIpAddressForEmail(string $email, string $ipAddress): bool
    {
        return false;
    }

    public function isKnownIpAddressForUser(int|string $userId, string $ipAddress): bool
    {
        return false;
    }
}
