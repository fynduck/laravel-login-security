<?php

namespace Fynduck\LoginSecurity\Events;

use Fynduck\LoginSecurity\Models\SignIn;
use Illuminate\Foundation\Events\Dispatchable;

/**
 * The account owner said a sign-in was not them (Actions\DenySignIn). The
 * app decides the rest: sign the account out everywhere, ask for a new
 * password, tell the admins.
 */
class SignInDenied
{
    use Dispatchable;

    public function __construct(public readonly SignIn $signIn) {}
}
