<?php

namespace Fynduck\LoginSecurity\Rules;

use Fynduck\LoginSecurity\AccountAlert;
use Fynduck\LoginSecurity\AutomaticBlock;
use Fynduck\LoginSecurity\Contracts\DetectionRule;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;

/**
 * Any IP with a wrong password for an account on alert (AccountAlert) that
 * the alert was not raised from: one failure is enough, for
 * login-security.account_alert_block_duration_minutes.
 */
class AccountOnAlert implements DetectionRule
{
    public function __construct(private readonly AccountAlert $accountAlert) {}

    public function evaluate(AuthenticationAttempt $attempt, string $ipAddress): ?AutomaticBlock
    {
        if (! $attempt->isWrongPassword() || $attempt->user_id === null) {
            return null;
        }

        $alertIpAddress = $this->accountAlert->raisedFrom($attempt->user_id);

        if ($alertIpAddress === null || $alertIpAddress === $ipAddress) {
            return null;
        }

        return new AutomaticBlock(
            trans('login-security::messages.account_alert_block_reason', ['email' => $attempt->email]),
            (int) config('login-security.account_alert_block_duration_minutes'),
        );
    }
}
