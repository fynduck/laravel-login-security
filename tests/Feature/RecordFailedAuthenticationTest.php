<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Http\Request;

/**
 * The RecordFailedAuthentication middleware, for a sign-in that does
 * not go through a guard: the response decides what is recorded.
 */
class RecordFailedAuthenticationTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        $router->post('/sign-in', static fn (Request $request) => match ($request->input('answer')) {
            'wrong'     => response()->json(['message' => 'No.'], 401),
            'coded'     => response()->json(['message' => 'No.', 'code' => 'code_invalid'], 401),
            'throttled' => response()->json(['message' => 'Slow down.'], 429),
            'blocked'   => response()->json(['message' => 'Blocked.', 'code' => 'account_blocked'], 403),
            'forbidden' => response()->json(['message' => 'Not yours.'], 403),
            default     => response()->json(['token' => 'x']),
        })->middleware(RecordFailedAuthentication::class . ':login');

        $router->post('/refresh', static fn () => response()->json(['message' => 'No.'], 401))
            ->middleware(RecordFailedAuthentication::class . ':refresh,refresh_token_invalid');
    }

    public function test_a_401_is_recorded_with_the_subject_and_the_client_and_never_the_password(): void
    {
        $user = $this->createUser();

        $this->fromIp(self::ATTACKER_IP)
            ->withHeaders(['User-Agent' => 'curl/8.0', 'Origin' => 'https://evil.example', 'X-Correlation-Id' => 'correlation-1'])
            ->postJson('/sign-in', ['email' => ' Victim@Example.com ', 'password' => 'hunter2-secret', 'answer' => 'wrong'])
            ->assertUnauthorized();

        $attempt = AuthenticationAttempt::query()->sole();
        $this->assertSame('login', $attempt->type);
        $this->assertSame(AuthenticationAttemptOutcome::Failed, $attempt->outcome);
        $this->assertSame('invalid_credentials', $attempt->reason);
        $this->assertSame('victim@example.com', $attempt->email);
        $this->assertNull($attempt->user_id, 'the lookup uses the email as typed, like the sign-in');
        $this->assertSame(self::ATTACKER_IP, $attempt->ip_address);
        $this->assertSame('curl/8.0', $attempt->user_agent);
        $this->assertSame('https://evil.example', $attempt->origin);
        $this->assertSame('correlation-1', $attempt->correlation_id);
        $this->assertStringNotContainsString('hunter2-secret', (string) json_encode($attempt->getAttributes()));

        $this->postJson('/sign-in', ['email' => 'victim@example.com', 'answer' => 'wrong']);
        $this->assertSame($user->id, AuthenticationAttempt::query()->latest('id')->first()->user_id);
    }

    public function test_the_reason_is_the_error_code_or_the_one_named_on_the_route(): void
    {
        $this->postJson('/sign-in', ['answer' => 'coded'])->assertUnauthorized();
        $this->postJson('/refresh')->assertUnauthorized();

        $this->assertSame(['code_invalid', 'refresh_token_invalid'], AuthenticationAttempt::query()->orderBy('id')->pluck('reason')->all());
    }

    public function test_429_and_block_refusals_are_recorded_and_everything_else_is_not(): void
    {
        $this->postJson('/sign-in', ['answer' => 'throttled'])->assertTooManyRequests();
        $this->postJson('/sign-in', ['answer' => 'blocked'])->assertForbidden();
        $this->postJson('/sign-in', ['answer' => 'forbidden'])->assertForbidden();
        $this->postJson('/sign-in', ['answer' => 'right'])->assertOk();

        $attempts = AuthenticationAttempt::query()->orderBy('id')->get();
        $this->assertSame([AuthenticationAttemptOutcome::Throttled, AuthenticationAttemptOutcome::Blocked], $attempts->pluck('outcome')->all());
        $this->assertSame(['too_many_requests', 'account_blocked'], $attempts->pluck('reason')->all());
    }

    public function test_a_failure_to_record_never_changes_the_answer(): void
    {
        config(['login-security.tables.authentication_attempts' => 'missing_table']);

        $this->postJson('/sign-in', ['answer' => 'wrong'])->assertUnauthorized()->assertJson(['message' => 'No.']);
    }
}
