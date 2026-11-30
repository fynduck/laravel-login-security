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
 * A blocked IP is answered the way the request expects: JSON for an API
 * call, back to the form for a form submission (Breeze, an Inertia form),
 * the app's 403 page for a page view.
 */
class IpBlockedResponseTest extends TestCase
{
    private const MESSAGE = 'Access from your network is blocked after too many failed sign-in attempts. Try again later or contact an administrator.';

    protected function defineRoutes($router): void
    {
        $router->get('/login', static fn () => 'The sign-in form')->middleware(['web', EnsureIpIsNotBlocked::class]);
        $router->post('/login', static fn () => redirect('/dashboard'))->middleware(['web', RecordFailedAuthentication::class . ':login', EnsureIpIsNotBlocked::class]);
    }

    protected function setUp(): void
    {
        parent::setUp();

        resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Manual);
    }

    public function test_a_page_view_gets_the_apps_403_page(): void
    {
        $this->fromIp(self::ATTACKER_IP)->get('/login')
            ->assertForbidden()
            ->assertHeader('Content-Type', 'text/html; charset=UTF-8')
            ->assertDontSee('The sign-in form');
    }

    public function test_a_form_goes_back_with_the_message_on_email_and_without_the_password(): void
    {
        $this->fromIp(self::ATTACKER_IP)->from('/login')
            ->post('/login', ['email' => 'victim@example.com', 'password' => 'secret'])
            ->assertRedirect('/login')
            ->assertSessionHasErrors(['email' => self::MESSAGE])
            ->assertSessionHasInput('email', 'victim@example.com')
            ->assertSessionMissing('_old_input.password');
    }

    public function test_an_inertia_form_goes_back_too(): void
    {
        $this->fromIp(self::ATTACKER_IP)->from('/login')
            ->withHeaders(['X-Inertia' => 'true', 'Accept' => 'text/html, application/xhtml+xml'])
            ->post('/login', ['email' => 'victim@example.com', 'password' => 'secret'])
            ->assertRedirect('/login')
            ->assertSessionHasErrors(['email' => self::MESSAGE]);
    }

    public function test_an_api_call_gets_json(): void
    {
        $this->fromIp(self::ATTACKER_IP)->postJson('/login')
            ->assertForbidden()
            ->assertExactJson(['message' => self::MESSAGE, 'code' => 'ip_blocked']);
    }

    public function test_a_blocked_form_submission_is_recorded_as_blocked(): void
    {
        $this->fromIp(self::ATTACKER_IP)->from('/login')->post('/login', ['email' => 'victim@example.com', 'password' => 'secret']);

        $attempt = AuthenticationAttempt::query()->sole();
        $this->assertSame(AuthenticationAttemptOutcome::Blocked, $attempt->outcome);
        $this->assertSame('ip_blocked', $attempt->reason);
        $this->assertSame('victim@example.com', $attempt->email);
    }

    public function test_other_ips_get_through(): void
    {
        $this->fromIp('198.51.100.7')->get('/login')->assertOk()->assertSee('The sign-in form');
    }
}
