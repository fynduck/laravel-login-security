<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\AccountAlert;
use Fynduck\LoginSecurity\Actions\BlockAccess;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

/**
 * Laravel's Validated and Login events carry the account rules: a blocked
 * account is refused once its password matched, and signing in ends the
 * account's alert. SessionGuard fires both, so a session app needs no code.
 */
class AccountBlockRefusalTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        $router->post('/login', static fn (Request $request) => Auth::attempt($request->only('email', 'password'))
            ? response()->json(['signed_in' => true])
            : response()->json(['message' => 'No.'], 422))->middleware('web');
    }

    public function test_a_blocked_account_is_refused_with_the_right_password_and_not_logged_in(): void
    {
        resolve(BlockAccess::class)->blockUser($this->createUser(), 'Compromised');

        $this->postJson('/login', ['email' => 'victim@example.com', 'password' => 'password'])
            ->assertForbidden()
            ->assertJson(['code' => 'account_blocked', 'message' => 'This account is blocked. Contact an administrator.']);

        $this->assertGuest();
    }

    public function test_a_wrong_password_for_a_blocked_account_does_not_reveal_the_block(): void
    {
        resolve(BlockAccess::class)->blockUser($this->createUser());

        $this->postJson('/login', ['email' => 'victim@example.com', 'password' => 'wrong'])->assertUnprocessable();
    }

    public function test_a_form_sign_in_goes_back_with_the_message_on_email(): void
    {
        resolve(BlockAccess::class)->blockUser($this->createUser());

        $this->from('/sign-in')->post('/login', ['email' => 'victim@example.com', 'password' => 'password'])
            ->assertRedirect('/sign-in')
            ->assertSessionHasErrors(['email' => 'This account is blocked. Contact an administrator.']);
    }

    public function test_a_lifted_or_expired_block_lets_the_account_in(): void
    {
        $accessBlock = resolve(BlockAccess::class)->blockUser($this->createUser());
        $accessBlock->unblock();

        $this->postJson('/login', ['email' => 'victim@example.com', 'password' => 'password'])->assertOk();
    }

    public function test_signing_in_ends_the_account_alert(): void
    {
        $user = $this->createUser();
        resolve(AccountAlert::class)->raise($user->id, self::ATTACKER_IP, 60);

        $this->postJson('/login', ['email' => 'victim@example.com', 'password' => 'password'])->assertOk();

        $this->assertNull(resolve(AccountAlert::class)->raisedFrom($user->id));
    }
}
