<?php

namespace Fynduck\LoginSecurity\SignInChecks;

use Fynduck\LoginSecurity\Contracts\SignInCheck;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\SignIn;

/**
 * An IP address the account never signed in from.
 */
class NewIpAddress implements SignInCheck
{
    public function evaluate(SignIn $signIn): ?string
    {
        if ($signIn->ip_address === null) {
            return null;
        }

        $isKnown = LoginSecurity::signInModel()::query()->earlierThan($signIn)->where('ip_address', $signIn->ip_address)->exists();

        return $isKnown ? null : trans('login-security::messages.new_ip_address', ['ip' => $signIn->ip_address]);
    }
}
