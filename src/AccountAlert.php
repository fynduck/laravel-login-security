<?php

namespace Fynduck\LoginSecurity;

use Illuminate\Support\Facades\Cache;

/**
 * An account whose password was guessed at from a new IP until that IP got
 * blocked (Rules\NewIpGuessingPassword), or from many IPs past the
 * account's budget (Rules\AccountGuessedFromManyIps). While the alert
 * lasts — as long as that block — a single failed password from any other
 * IP the account never signed in from blocks that IP too
 * (Rules\AccountOnAlert), so switching addresses does not buy an attacker
 * fresh guesses. The owner, who has the password, signs in at the
 * first try, and the app ends the alert then (clear()).
 */
class AccountAlert
{
    public function raise(int|string $userId, string $ipAddress, int $minutes): void
    {
        Cache::put($this->key($userId), $ipAddress, now()->addMinutes($minutes));
    }

    /**
     * The IP that raised the alert, or null when the account is not on alert.
     */
    public function raisedFrom(int|string $userId): ?string
    {
        $ipAddress = Cache::get($this->key($userId));

        return is_string($ipAddress) ? $ipAddress : null;
    }

    public function clear(int|string $userId): void
    {
        Cache::forget($this->key($userId));
    }

    private function key(int|string $userId): string
    {
        return 'security:account-alert:' . $userId;
    }
}
