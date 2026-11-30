<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Support\Facades\Auth;

/**
 * login-security.record_auth_events off: an app that records through the
 * middleware does not record twice.
 */
class AuthEventsDisabledTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('login-security.record_auth_events', false);
    }

    public function test_the_guard_events_are_not_recorded(): void
    {
        $this->createUser();

        $this->assertFalse(Auth::attempt(['email' => 'victim@example.com', 'password' => 'wrong']));

        $this->assertDatabaseCount('authentication_attempts', 0);
    }
}
