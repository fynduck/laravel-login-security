<?php

namespace Fynduck\LoginSecurity\SignInChecks;

use Fynduck\LoginSecurity\Contracts\SignInCheck;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\SignIn;

/**
 * A browser and platform ("Chrome on Windows") the account never signed in
 * with. Passes when the User-Agent tells neither.
 */
class NewDevice implements SignInCheck
{
    public function evaluate(SignIn $signIn): ?string
    {
        if ($signIn->device === null) {
            return null;
        }

        $isKnown = LoginSecurity::signInModel()::query()->earlierThan($signIn)->where('device', $signIn->device)->exists();

        return $isKnown ? null : trans('login-security::messages.new_device', ['device' => $signIn->device]);
    }
}
