<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Actions\BlockAccess;
use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked;
use Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Fynduck\LoginSecurity\Tests\TestCase;

/**
 * The package sets the middleware order itself (Laravel's middleware
 * priority): RecordFailedAuthentication, then EnsureIpIsNotBlocked, then the
 * throttle — even on a route that lists them the other way round.
 */
class MiddlewareOrderTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        $router->post('/sign-in', static fn () => response()->json(['message' => 'No.'], 401))
            ->middleware(['throttle:2,1', EnsureIpIsNotBlocked::class, RecordFailedAuthentication::class . ':login']);
    }

    public function test_the_throttles_429_is_recorded(): void
    {
        foreach (range(1, 3) as $attempt) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => 'a@example.com']);
        }

        $this->assertSame(
            [AuthenticationAttemptOutcome::Failed, AuthenticationAttemptOutcome::Failed, AuthenticationAttemptOutcome::Throttled],
            AuthenticationAttempt::query()->orderBy('id')->pluck('outcome')->all(),
        );
    }

    public function test_a_blocked_ip_is_refused_and_recorded_without_spending_rate_limit_budget(): void
    {
        $accessBlock = resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Manual);

        foreach (range(1, 3) as $attempt) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in')->assertForbidden()->assertJson(['code' => 'ip_blocked']);
        }

        $this->assertSame(3, AuthenticationAttempt::query()->where('outcome', AuthenticationAttemptOutcome::Blocked)->count());

        $accessBlock->unblock();

        $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in')->assertUnauthorized();
    }
}
