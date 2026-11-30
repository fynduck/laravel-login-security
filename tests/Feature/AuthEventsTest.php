<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

/**
 * A session app (Breeze, Fortify, the ejected site) records with no code of
 * its own: Laravel's Failed and Lockout events.
 */
class AuthEventsTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        $router->post('/login', static function (Request $request) {
            if ($request->input('locked')) {
                event(new Lockout($request));

                return response()->json(['message' => 'Too many attempts.'], 429);
            }

            return Auth::attempt($request->only('email', 'password'))
                ? response()->json(['signed_in' => true])
                : response()->json(['message' => 'No.'], 422);
        })->middleware('web');
    }

    public function test_a_wrong_password_through_the_guard_is_recorded_with_the_account(): void
    {
        $user = $this->createUser();

        $this->fromIp(self::ATTACKER_IP)->postJson('/login', ['email' => 'victim@example.com', 'password' => 'wrong'])->assertUnprocessable();

        $attempt = AuthenticationAttempt::query()->sole();
        $this->assertSame('login', $attempt->type);
        $this->assertSame(AuthenticationAttemptOutcome::Failed, $attempt->outcome);
        $this->assertSame('invalid_credentials', $attempt->reason);
        $this->assertSame('victim@example.com', $attempt->email);
        $this->assertSame($user->id, $attempt->user_id);
        $this->assertSame(self::ATTACKER_IP, $attempt->ip_address);
    }

    public function test_a_lockout_is_recorded_as_throttled_and_a_right_password_not_at_all(): void
    {
        $this->createUser();

        $this->postJson('/login', ['email' => 'victim@example.com', 'locked' => true])->assertTooManyRequests();
        $this->postJson('/login', ['email' => 'victim@example.com', 'password' => 'password'])->assertOk();

        $attempt = AuthenticationAttempt::query()->sole();
        $this->assertSame(AuthenticationAttemptOutcome::Throttled, $attempt->outcome);
        $this->assertSame('too_many_requests', $attempt->reason);
        $this->assertSame('victim@example.com', $attempt->email);
    }

    public function test_wrong_passwords_through_the_guard_get_the_ip_blocked(): void
    {
        $this->createUser();

        foreach (range(1, 5) as $attempt) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/login', ['email' => 'victim@example.com', 'password' => 'wrong']);
        }

        $this->assertDatabaseHas('access_blocks', ['ip_address' => self::ATTACKER_IP, 'type' => 'ip']);
    }
}
