<?php

namespace Fynduck\LoginSecurity\Events;

use Fynduck\LoginSecurity\Models\SignIn;
use Illuminate\Foundation\Events\Dispatchable;

/**
 * A successful sign-in scored `medium` or `high` (SignInRecorder):
 * `$signIn->reasons` says why. Dispatched in the sign-in request; queue a
 * listener that does slow work.
 */
class SuspiciousSignInDetected
{
    use Dispatchable;

    public function __construct(public readonly SignIn $signIn) {}
}
