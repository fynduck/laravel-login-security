<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\AccountAlert;
use Fynduck\LoginSecurity\Actions\BlockAccess;
use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked;
use Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

/**
 * login-security.enabled off: the package behaves as if it were not
 * installed. Blocks and attempts already stored stay where they are.
 */
class SwitchedOffTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        $router->post('/api-sign-in', static fn () => response()->json(['message' => 'No.'], 401))
            ->middleware([RecordFailedAuthentication::class . ':login', EnsureIpIsNotBlocked::class]);

        $router->post('/login', static fn (Request $request) => Auth::attempt($request->only('email', 'password'))
            ? response()->json(['signed_in' => true])
            : response()->json(['message' => 'No.'], 422))->middleware('web');
    }

    protected function setUp(): void
    {
        parent::setUp();

        config(['login-security.block_attempts' => 2]);
    }

    public function test_nothing_is_recorded_or_blocked(): void
    {
        $this->createUser();
        config(['login-security.enabled' => false]);

        foreach (range(1, 5) as $attempt) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/api-sign-in', ['email' => 'victim@example.com'])->assertUnauthorized();
            $this->fromIp(self::ATTACKER_IP)->postJson('/login', ['email' => 'victim@example.com', 'password' => 'wrong'])->assertUnprocessable();
        }

        $this->assertDatabaseCount('authentication_attempts', 0);
        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_existing_blocks_are_not_enforced_and_kept(): void
    {
        $user = $this->createUser();
        resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Manual);
        resolve(BlockAccess::class)->blockUser($user);
        resolve(AccountAlert::class)->raise($user->id, '198.51.100.7', 60);
        config(['login-security.enabled' => false]);

        $this->fromIp(self::ATTACKER_IP)->postJson('/api-sign-in')->assertUnauthorized();
        $this->fromIp(self::ATTACKER_IP)->postJson('/login', ['email' => 'victim@example.com', 'password' => 'password'])->assertOk();

        $this->assertDatabaseCount('access_blocks', 2);
        $this->assertSame('198.51.100.7', resolve(AccountAlert::class)->raisedFrom($user->id), 'the alert is left for when the package is back on');
    }

    public function test_switching_back_on_restores_everything(): void
    {
        resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Manual);
        config(['login-security.enabled' => false]);
        $this->fromIp(self::ATTACKER_IP)->postJson('/api-sign-in')->assertUnauthorized();

        config(['login-security.enabled' => true]);

        $this->fromIp(self::ATTACKER_IP)->postJson('/api-sign-in')->assertForbidden()->assertJson(['code' => 'ip_blocked']);
    }
}
