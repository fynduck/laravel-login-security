<?php

namespace Fynduck\LoginSecurity\SignInChecks;

use Fynduck\LoginSecurity\Contracts\SignInCheck;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\SignIn;

/**
 * A country the account never signed in from. Passes when the location is
 * unknown (no geolocation database, a private address).
 */
class NewCountry implements SignInCheck
{
    public function evaluate(SignIn $signIn): ?string
    {
        if ($signIn->country_code === null) {
            return null;
        }

        $isKnown = LoginSecurity::signInModel()::query()->earlierThan($signIn)->where('country_code', $signIn->country_code)->exists();

        return $isKnown ? null : trans('login-security::messages.new_country', ['country' => $signIn->country_code]);
    }
}
