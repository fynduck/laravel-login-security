<?php

namespace Fynduck\LoginSecurity\Http\Middleware;

use Closure;
use Fynduck\LoginSecurity\AuthenticationAttemptRecorder;
use Fynduck\LoginSecurity\Contracts\AttemptSubjectResolver;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Records a failed sign-in (AuthenticationAttemptRecorder) for an app whose
 * sign-in does not go through a guard:
 * `->middleware(RecordFailedAuthentication::class . ':{type},{reason}')`.
 * `type` is the attempt type of the route (`login` for the password step);
 * `reason` is the one recorded for a 401 that carries no `code`,
 * `invalid_credentials` when left out. Passes every request through while
 * login-security.enabled is off.
 *
 * The package puts it before EnsureIpIsNotBlocked and `throttle` in
 * Laravel's middleware priority, so their 403 and 429 answers are recorded
 * too, in whatever order a route lists them.
 */
class RecordFailedAuthentication
{
    public function __construct(
        private readonly AttemptSubjectResolver $attemptSubjectResolver,
        private readonly AuthenticationAttemptRecorder $authenticationAttemptRecorder,
    ) {}

    public function handle(Request $request, Closure $next, string $type, string $reason = 'invalid_credentials'): Response
    {
        if (! LoginSecurity::isEnabled()) {
            return $next($request);
        }

        $subject = $this->attemptSubjectResolver->subjectOf($request, $type);

        $response = $next($request);

        // Recording must never turn a sign-in answer into a 500.
        rescue(fn () => $this->authenticationAttemptRecorder->recordResponse($request, $response, $type, $subject, $reason));

        return $response;
    }
}
