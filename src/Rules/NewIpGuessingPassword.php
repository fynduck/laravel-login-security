<?php

namespace Fynduck\LoginSecurity\Rules;

use Fynduck\LoginSecurity\AccountAlert;
use Fynduck\LoginSecurity\AutomaticBlock;
use Fynduck\LoginSecurity\Contracts\DetectionRule;
use Fynduck\LoginSecurity\Contracts\SignInHistory;
use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;

/**
 * An IP the account never signed in from (SignInHistory) with
 * login-security.new_ip_block_attempts wrong passwords for that email within
 * login-security.block_window_minutes, for
 * login-security.new_ip_block_duration_minutes. This also puts the account
 * on alert (AccountAlert) for as long as that block lasts.
 */
class NewIpGuessingPassword implements DetectionRule
{
    public function __construct(
        private readonly SignInHistory $signInHistory,
        private readonly AccountAlert $accountAlert,
    ) {}

    public function evaluate(AuthenticationAttempt $attempt, string $ipAddress): ?AutomaticBlock
    {
        if (! $attempt->isWrongPassword()) {
            return null;
        }

        if ($attempt->user_id !== null && $this->signInHistory->isKnownIpAddressForUser($attempt->user_id, $ipAddress)) {
            return null;
        }

        $windowMinutes = (int) config('login-security.block_window_minutes');

        $failures = LoginSecurity::authenticationAttemptModel()::query()
            ->where('ip_address', $ipAddress)
            ->where('email', $attempt->email)
            ->where('type', LoginSecurity::PASSWORD_ATTEMPT_TYPE)
            ->where('outcome', AuthenticationAttemptOutcome::Failed)
            ->where('created_at', '>=', now()->subMinutes($windowMinutes))
            ->count();

        if ($failures < (int) config('login-security.new_ip_block_attempts')) {
            return null;
        }

        $durationMinutes = (int) config('login-security.new_ip_block_duration_minutes');

        if ($attempt->user_id !== null) {
            $this->accountAlert->raise($attempt->user_id, $ipAddress, $durationMinutes);
        }

        return new AutomaticBlock(
            trans('login-security::messages.new_ip_block_reason', ['attempts' => $failures, 'email' => $attempt->email, 'minutes' => $windowMinutes]),
            $durationMinutes,
        );
    }
}
