<?php

namespace Fynduck\LoginSecurity\Listeners;

use Fynduck\LoginSecurity\SignInRecorder;
use Illuminate\Auth\Events\Login;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Http\Request;

/**
 * A sign-in through a guard (Laravel's Login event) is recorded and
 * checked (SignInRecorder). A session restored from the "remember me"
 * cookie fires Login too, but is not a sign-in: it is skipped.
 */
class RecordSignIn
{
    public function __construct(
        private readonly SignInRecorder $signInRecorder,
        private readonly AuthFactory $authFactory,
        private readonly Request $request,
    ) {}

    public function handle(Login $event): void
    {
        $guard = $this->authFactory->guard($event->guard);

        if (method_exists($guard, 'viaRemember') && $guard->viaRemember()) {
            return;
        }

        // Recording must never turn a sign-in into an error.
        rescue(fn () => $this->signInRecorder->record($event->user, $this->request));
    }
}
