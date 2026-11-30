<?php

namespace Fynduck\LoginSecurity;

use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\Exceptions\AccountBlocked;
use Fynduck\LoginSecurity\Exceptions\IpBlocked;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Turns the response of a sign-in endpoint into an authentication_attempts
 * row when it is a failure — a 401, a 429, or a 403 `ip_blocked` /
 * `account_blocked` — and hands it to BruteForceDetector. Who the request
 * was about (`$subject`) comes from the app's AttemptSubjectResolver. No
 * password, code or token is ever written.
 */
class AuthenticationAttemptRecorder
{
    public function __construct(private readonly BruteForceDetector $bruteForceDetector) {}

    /**
     * @param  array{email: ?string, user_id: int|string|null}  $subject
     * @param  string  $defaultReason  the reason of a 401 that carries no `code`
     */
    public function recordResponse(Request $request, Response $response, string $type, array $subject, string $defaultReason = 'invalid_credentials'): ?AuthenticationAttempt
    {
        $code = $this->errorCode($response);
        $blockCode = $this->blockCode($response, $code);

        [$outcome, $reason] = match (true) {
            $response->getStatusCode() === Response::HTTP_UNAUTHORIZED      => [AuthenticationAttemptOutcome::Failed, $code ?? $defaultReason],
            $response->getStatusCode() === Response::HTTP_TOO_MANY_REQUESTS => [AuthenticationAttemptOutcome::Throttled, 'too_many_requests'],
            $blockCode !== null                                             => [AuthenticationAttemptOutcome::Blocked, $blockCode],
            default                                                         => [null, null],
        };

        if ($outcome === null) {
            return null;
        }

        return $this->record($request, $type, $outcome, $reason, $subject);
    }

    /**
     * @param  array{email: ?string, user_id: int|string|null}  $subject
     */
    public function record(Request $request, string $type, AuthenticationAttemptOutcome $outcome, string $reason, array $subject): AuthenticationAttempt
    {
        $attempt = LoginSecurity::authenticationAttemptModel()::query()->create([
            'type'            => $type,
            'outcome'         => $outcome,
            'reason'          => $reason,
            'email'           => $subject['email'],
            'user_id'         => $subject['user_id'],
            'ip_address'      => $this->truncate($request->ip(), 45),
            'forwarded_for'   => $this->header($request, 'X-Forwarded-For', 512),
            'user_agent'      => $this->truncate($request->userAgent(), 512),
            'accept_language' => $this->header($request, 'Accept-Language', 255),
            'referer'         => $this->header($request, 'Referer', 512),
            'origin'          => $this->header($request, 'Origin', 255),
            'method'          => $request->method(),
            'path'            => mb_substr($request->path(), 0, 255),
            'correlation_id'  => $this->header($request, 'X-Correlation-Id', 64),
        ]);

        // A refused request from a blocked IP is already handled, and the
        // ignored types (login-security.ignored_types) are not guesses.
        $countsAsGuess = $outcome !== AuthenticationAttemptOutcome::Blocked && ! in_array($type, LoginSecurity::ignoredAttemptTypes(), true);

        if ($countsAsGuess) {
            $this->bruteForceDetector->inspect($attempt);
        }

        return $attempt;
    }

    /**
     * `ip_blocked` or `account_blocked`: from a 403 JSON answer, or from the
     * exception behind the response, so a form submission answered with a
     * redirect back (Exceptions\IpBlocked, AccountBlocked) counts too.
     */
    private function blockCode(Response $response, ?string $code): ?string
    {
        $exception = property_exists($response, 'exception') ? $response->exception : null;

        return match (true) {
            $exception instanceof IpBlocked                                                                                     => IpBlocked::CODE,
            $exception instanceof AccountBlocked                                                                                => 'account_blocked',
            $response->getStatusCode() === Response::HTTP_FORBIDDEN && in_array($code, ['ip_blocked', 'account_blocked'], true) => $code,
            default                                                                                                             => null,
        };
    }

    private function errorCode(Response $response): ?string
    {
        $payload = json_decode((string) $response->getContent(), true);

        return is_array($payload) && is_string($payload['code'] ?? null) ? $payload['code'] : null;
    }

    private function header(Request $request, string $name, int $maxLength): ?string
    {
        return $this->truncate($request->headers->get($name), $maxLength);
    }

    private function truncate(?string $value, int $maxLength): ?string
    {
        return $value !== null && $value !== '' ? mb_substr($value, 0, $maxLength) : null;
    }
}
