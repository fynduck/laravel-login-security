<?php

namespace Fynduck\LoginSecurity\Listeners;

use Fynduck\LoginSecurity\AuthenticationAttemptRecorder;
use Fynduck\LoginSecurity\Contracts\AttemptSubjectResolver;
use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Auth\Events\Lockout;

/**
 * A sign-in stopped by the login rate limiter (the Lockout event of the
 * starter kits and Fortify): recorded as a throttled `login` attempt,
 * `too_many_requests`, about the account the AttemptSubjectResolver finds.
 */
class RecordLockout
{
    public function __construct(
        private readonly AuthenticationAttemptRecorder $authenticationAttemptRecorder,
        private readonly AttemptSubjectResolver $attemptSubjectResolver,
    ) {}

    public function handle(Lockout $event): void
    {
        if (! LoginSecurity::isEnabled()) {
            return;
        }

        // Recording must never turn a sign-in answer into a 500.
        rescue(fn () => $this->authenticationAttemptRecorder->record(
            $event->request,
            LoginSecurity::PASSWORD_ATTEMPT_TYPE,
            AuthenticationAttemptOutcome::Throttled,
            'too_many_requests',
            $this->attemptSubjectResolver->subjectOf($event->request, LoginSecurity::PASSWORD_ATTEMPT_TYPE),
        ));
    }
}
