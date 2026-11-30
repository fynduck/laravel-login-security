<?php

namespace Fynduck\LoginSecurity\Contracts;

use Fynduck\LoginSecurity\Models\SignIn;

/**
 * One check of a successful sign-in, listed in login-security.sign_in_checks
 * with its score. Asked only when the account has signed in before; returns
 * why the sign-in looks unusual, or null when it does not.
 */
interface SignInCheck
{
    public function evaluate(SignIn $signIn): ?string;
}
