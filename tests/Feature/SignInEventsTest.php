<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Contracts\SignInHistory;
use Fynduck\LoginSecurity\Models\SignIn;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Support\Facades\Auth;

/**
 * A session app records sign-ins with no code of its own (Laravel's Login
 * event), and the sign_ins table is the default sign-in history.
 */
class SignInEventsTest extends TestCase
{
    public function test_a_sign_in_through_the_guard_is_recorded(): void
    {
        $user = $this->createUser();

        $this->assertTrue(Auth::attempt(['email' => 'victim@example.com', 'password' => 'password']));

        $signIn = SignIn::query()->sole();
        $this->assertSame($user->id, $signIn->user_id);
    }

    public function test_a_failed_attempt_is_not_a_sign_in(): void
    {
        $this->createUser();

        $this->assertFalse(Auth::attempt(['email' => 'victim@example.com', 'password' => 'wrong']));

        $this->assertDatabaseCount('sign_ins', 0);
    }

    public function test_the_sign_ins_table_is_the_default_sign_in_history(): void
    {
        $user = $this->createUser();
        Auth::attempt(['email' => 'victim@example.com', 'password' => 'password']);
        $history = resolve(SignInHistory::class);

        $this->assertTrue($history->isKnownIpAddressForUser($user->id, '127.0.0.1'));
        $this->assertTrue($history->isKnownIpAddressForEmail('victim@example.com', '127.0.0.1'));
        $this->assertFalse($history->isKnownIpAddressForUser($user->id, self::ATTACKER_IP));

        SignIn::query()->update(['denied_at' => now()]);
        $this->assertFalse($history->isKnownIpAddressForUser($user->id, '127.0.0.1'), 'a denied sign-in makes nothing known');
    }
}
