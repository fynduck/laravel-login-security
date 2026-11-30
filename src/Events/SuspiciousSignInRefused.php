<?php

namespace Fynduck\LoginSecurity\Events;

use Fynduck\LoginSecurity\Models\SignIn;
use Illuminate\Foundation\Events\Dispatchable;

/**
 * A suspicious sign-in was refused (SuspiciousSignInResponses), right
 * before Exceptions\SignInRefused is thrown.
 */
class SuspiciousSignInRefused
{
    use Dispatchable;

    public function __construct(public readonly SignIn $signIn) {}
}
