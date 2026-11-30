<?php

namespace Fynduck\LoginSecurity\Listeners;

use Fynduck\LoginSecurity\Exceptions\SignInRefused;
use Fynduck\LoginSecurity\SignInRecorder;
use Illuminate\Auth\Events\Login;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\Request;
use Throwable;

/**
 * A sign-in through a guard (Laravel's Login event) is recorded and
 * checked (SignInRecorder). A session restored from the "remember me"
 * cookie fires Login too, but is not a sign-in: it is skipped. When a
 * configured response refuses the sign-in, the user is logged out again
 * before SignInRefused reaches the app; any other recording error is only
 * reported, so it never breaks a sign-in.
 */
class RecordSignIn
{
    public function __construct(
        private readonly SignInRecorder $signInRecorder,
        private readonly AuthFactory $authFactory,
        private readonly Request $request,
    ) {}

    /**
     * @throws SignInRefused
     */
    public function handle(Login $event): void
    {
        $guard = $this->authFactory->guard($event->guard);

        if (method_exists($guard, 'viaRemember') && $guard->viaRemember()) {
            return;
        }

        try {
            $this->signInRecorder->record($event->user, $this->request);
        } catch (SignInRefused $exception) {
            if ($guard instanceof StatefulGuard) {
                $guard->logout();
            }

            throw $exception;
        } catch (Throwable $exception) {
            report($exception);
        }
    }
}
