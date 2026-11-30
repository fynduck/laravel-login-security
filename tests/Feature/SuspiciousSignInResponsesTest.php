<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Fynduck\LoginSecurity\Events\SuspiciousSignInRefused;
use Fynduck\LoginSecurity\Exceptions\SignInRefused;
use Fynduck\LoginSecurity\Models\AccessBlock;
use Fynduck\LoginSecurity\Models\SignIn;
use Fynduck\LoginSecurity\SignInRecorder;
use Fynduck\LoginSecurity\Tests\Fixtures\User;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;

/**
 * login-security.suspicious_sign_in_responses: refuse, block the IP, block
 * the account — each from a risk level, all off by default. A new device
 * scores 25 (medium); a new device, IP and country together reach high.
 */
class SuspiciousSignInResponsesTest extends TestCase
{
    private const KNOWN_BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';

    private const NEW_BROWSER = 'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0';

    private User $user;

    protected function defineRoutes($router): void
    {
        $router->post('/login', static fn (Request $request) => Auth::attempt($request->only('email', 'password'))
            ? response()->json(['signed_in' => true])
            : response()->json(['message' => 'No.'], 422))->middleware('web');
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->user = $this->createUser();
        $this->signIn('198.51.100.1', self::KNOWN_BROWSER);
    }

    public function test_by_default_a_suspicious_sign_in_is_only_flagged(): void
    {
        $signIn = $this->signIn(self::ATTACKER_IP, self::NEW_BROWSER);

        $this->assertTrue($signIn->risk_level->isSuspicious());
        $this->assertNull($signIn->refused_at);
        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_a_refused_sign_in_is_marked_announced_and_never_known_later(): void
    {
        Event::fake([SuspiciousSignInRefused::class]);
        config(['login-security.suspicious_sign_in_responses.refuse_from' => 'medium']);

        $this->assertRefused(fn () => $this->signIn('198.51.100.1', self::NEW_BROWSER));

        $refused = SignIn::query()->latest('id')->first();
        $this->assertNotNull($refused->refused_at);
        Event::assertDispatched(SuspiciousSignInRefused::class, static fn (SuspiciousSignInRefused $event): bool => $event->signIn->is($refused));

        // The refused device is still new next time.
        $this->assertRefused(fn () => $this->signIn('198.51.100.1', self::NEW_BROWSER));
    }

    public function test_the_ip_is_blocked_from_the_configured_level_and_the_sign_in_refused(): void
    {
        config(['login-security.suspicious_sign_in_responses.block_ip_from' => 'high']);

        $medium = $this->signIn('198.51.100.1', self::NEW_BROWSER);
        $this->assertNull($medium->refused_at, 'medium does not reach high');

        config(['login-security.sign_in_checks' => [\Fynduck\LoginSecurity\SignInChecks\NewIpAddress::class => 70]]);
        $this->assertRefused(fn () => $this->signIn(self::ATTACKER_IP, self::NEW_BROWSER));

        $accessBlock = AccessBlock::query()->sole();
        $this->assertSame(AccessBlockType::Ip, $accessBlock->type);
        $this->assertSame(AccessBlockSource::Automatic, $accessBlock->source);
        $this->assertSame(self::ATTACKER_IP, $accessBlock->ip_address);
        $this->assertStringStartsWith('Suspicious sign-in (high): New IP address', $accessBlock->reason);
        $this->assertTrue($accessBlock->expires_at->between(now()->addMinutes(60 * 24 - 1), now()->addMinutes(60 * 24 + 1)));
    }

    public function test_an_allowlisted_ip_is_never_blocked(): void
    {
        config([
            'login-security.suspicious_sign_in_responses.block_ip_from' => 'medium',
            'login-security.never_block_ips'                            => [self::ATTACKER_IP],
        ]);

        $signIn = $this->signIn(self::ATTACKER_IP, self::NEW_BROWSER);

        $this->assertNull($signIn->refused_at);
        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_the_account_is_blocked_until_lifted_and_the_sign_in_refused(): void
    {
        config(['login-security.suspicious_sign_in_responses.block_account_from' => 'medium']);

        $this->assertRefused(fn () => $this->signIn('198.51.100.1', self::NEW_BROWSER));

        $accessBlock = AccessBlock::query()->sole();
        $this->assertSame(AccessBlockType::User, $accessBlock->type);
        $this->assertSame(AccessBlockSource::Automatic, $accessBlock->source);
        $this->assertNull($accessBlock->expires_at);
        $this->assertTrue($this->user->fresh()->isBlocked());
    }

    public function test_a_refused_sign_in_through_the_guard_is_logged_out_with_403(): void
    {
        config(['login-security.suspicious_sign_in_responses.refuse_from' => 'medium']);

        $this->withHeader('User-Agent', self::NEW_BROWSER)
            ->postJson('/login', ['email' => 'victim@example.com', 'password' => 'password'])
            ->assertForbidden()
            ->assertJson(['code' => 'sign_in_refused']);

        $this->assertGuest();
    }

    private function assertRefused(callable $signIn): void
    {
        try {
            $signIn();
            $this->fail('The sign-in was not refused.');
        } catch (SignInRefused) {
            $this->addToAssertionCount(1);
        }
    }

    private function signIn(string $ipAddress, string $userAgent): ?SignIn
    {
        $request = Request::create('/login', 'POST', server: ['REMOTE_ADDR' => $ipAddress, 'HTTP_USER_AGENT' => $userAgent]);

        return resolve(SignInRecorder::class)->record($this->user, $request);
    }
}
