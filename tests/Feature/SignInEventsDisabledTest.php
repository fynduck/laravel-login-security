<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Support\Facades\Auth;

/**
 * login-security.record_sign_ins off: an app that calls SignInRecorder
 * itself does not record a guard's sign-ins twice.
 */
class SignInEventsDisabledTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('login-security.record_sign_ins', false);
    }

    public function test_the_login_event_is_not_recorded(): void
    {
        $this->createUser();

        $this->assertTrue(Auth::attempt(['email' => 'victim@example.com', 'password' => 'password']));

        $this->assertDatabaseCount('sign_ins', 0);
    }
}
