<?php

namespace Fynduck\LoginSecurity\Rules;

use Fynduck\LoginSecurity\AutomaticBlock;
use Fynduck\LoginSecurity\Contracts\DetectionRule;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;

/**
 * Any IP with login-security.block_attempts failed sign-ins of any kind
 * within login-security.block_window_minutes, for
 * login-security.block_duration_minutes. Every recorded failure counts —
 * including the ones refused by an earlier block, so an address that keeps
 * hammering through its block is blocked again the moment it ends — except
 * the login-security.ignored_types.
 */
class TooManyFailuresFromIp implements DetectionRule
{
    public function evaluate(AuthenticationAttempt $attempt, string $ipAddress): ?AutomaticBlock
    {
        $windowMinutes = (int) config('login-security.block_window_minutes');

        $failures = LoginSecurity::authenticationAttemptModel()::query()
            ->where('ip_address', $ipAddress)
            ->whereNotIn('type', LoginSecurity::ignoredAttemptTypes())
            ->where('created_at', '>=', now()->subMinutes($windowMinutes))
            ->count();

        if ($failures < (int) config('login-security.block_attempts')) {
            return null;
        }

        return new AutomaticBlock(
            trans('login-security::messages.automatic_block_reason', ['attempts' => $failures, 'minutes' => $windowMinutes]),
            (int) config('login-security.block_duration_minutes'),
        );
    }
}
