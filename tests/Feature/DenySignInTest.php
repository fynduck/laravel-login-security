<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Actions\DenySignIn;
use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Fynduck\LoginSecurity\Events\SignInDenied;
use Fynduck\LoginSecurity\Models\AccessBlock;
use Fynduck\LoginSecurity\Models\SignIn;
use Fynduck\LoginSecurity\SignInRecorder;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;

/**
 * "This wasn't me": the app wires how the owner says it and calls
 * DenySignIn; login-security.denied_sign_in_responses may block.
 */
class DenySignInTest extends TestCase
{
    private SignIn $signIn;

    protected function setUp(): void
    {
        parent::setUp();

        $request = Request::create('/login', 'POST', server: ['REMOTE_ADDR' => self::ATTACKER_IP]);
        $this->signIn = resolve(SignInRecorder::class)->record($this->createUser(), $request);
    }

    public function test_the_sign_in_is_marked_denied_once_and_announced(): void
    {
        Event::fake([SignInDenied::class]);

        resolve(DenySignIn::class)->deny($this->signIn);
        resolve(DenySignIn::class)->deny($this->signIn->fresh());

        $this->assertNotNull($this->signIn->fresh()->denied_at);
        Event::assertDispatchedTimes(SignInDenied::class, 1);
        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_the_ip_and_the_account_are_blocked_when_configured(): void
    {
        config([
            'login-security.denied_sign_in_responses.block_ip'      => true,
            'login-security.denied_sign_in_responses.block_account' => true,
        ]);

        resolve(DenySignIn::class)->deny($this->signIn);

        $this->assertSame([AccessBlockType::Ip, AccessBlockType::User], AccessBlock::query()->orderBy('id')->pluck('type')->all());
        $this->assertSame('Sign-in reported as not the account owner.', AccessBlock::query()->first()->reason);
        $this->assertTrue($this->signIn->user->isBlocked());
    }
}
