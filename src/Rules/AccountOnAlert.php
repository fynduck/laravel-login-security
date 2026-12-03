<?php

namespace Fynduck\LoginSecurity\Rules;

use Fynduck\LoginSecurity\AccountAlert;
use Fynduck\LoginSecurity\AutomaticBlock;
use Fynduck\LoginSecurity\Contracts\DetectionRule;
use Fynduck\LoginSecurity\Contracts\SignInHistory;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;

/**
 * Any IP the account never signed in from (SignInHistory), other than the
 * one that raised the alert, with a wrong password for an account on alert
 * (AccountAlert): one failure is enough, for
 * login-security.account_alert_block_duration_minutes. An IP the owner
 * signs in from is left to the other rules, so a typo at home does not
 * lock the owner out.
 */
class AccountOnAlert implements DetectionRule
{
    public function __construct(
        private readonly AccountAlert $accountAlert,
        private readonly SignInHistory $signInHistory,
    ) {}

    public function evaluate(AuthenticationAttempt $attempt, string $ipAddress): ?AutomaticBlock
    {
        if (! $attempt->isWrongPassword() || $attempt->user_id === null) {
            return null;
        }

        $alertIpAddress = $this->accountAlert->raisedFrom($attempt->user_id);

        if ($alertIpAddress === null || $alertIpAddress === $ipAddress) {
            return null;
        }

        if ($this->signInHistory->isKnownIpAddressForUser($attempt->user_id, $ipAddress)) {
            return null;
        }

        return new AutomaticBlock(
            trans('login-security::messages.account_alert_block_reason', ['email' => $attempt->email]),
            (int) config('login-security.account_alert_block_duration_minutes'),
        );
    }
}
