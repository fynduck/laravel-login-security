<?php

namespace Fynduck\LoginSecurity\Listeners;

use Fynduck\LoginSecurity\AuthenticationAttemptRecorder;
use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Request;
use Illuminate\Support\Str;

/**
 * A wrong password through a guard (Auth::attempt(), Fortify, Breeze):
 * recorded as a failed `login` attempt, `invalid_credentials`. The account
 * is the one the guard found for the credentials, if any.
 */
class RecordFailedSignIn
{
    public function __construct(
        private readonly AuthenticationAttemptRecorder $authenticationAttemptRecorder,
        private readonly Request $request,
    ) {}

    public function handle(Failed $event): void
    {
        if (! LoginSecurity::isEnabled()) {
            return;
        }

        $email = $event->credentials['email'] ?? null;

        // Recording must never turn a sign-in answer into a 500.
        rescue(fn () => $this->authenticationAttemptRecorder->record(
            $this->request,
            LoginSecurity::PASSWORD_ATTEMPT_TYPE,
            AuthenticationAttemptOutcome::Failed,
            'invalid_credentials',
            [
                'email'   => is_string($email) && trim($email) !== '' ? mb_substr(Str::lower(trim($email)), 0, 255) : null,
                'user_id' => $event->user?->getAuthIdentifier(),
            ],
        ));
    }
}
