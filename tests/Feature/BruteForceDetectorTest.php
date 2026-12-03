<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\AccountAlert;
use Fynduck\LoginSecurity\AutomaticBlock;
use Fynduck\LoginSecurity\Contracts\DetectionRule;
use Fynduck\LoginSecurity\Contracts\SignInHistory;
use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Fynduck\LoginSecurity\Events\AccessBlocked;
use Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked;
use Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication;
use Fynduck\LoginSecurity\Models\AccessBlock;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Fynduck\LoginSecurity\Models\SignIn;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Support\Facades\Event;

/**
 * The four default rules, in their order, the allowlist, the ignored
 * types, and rules an app lists itself.
 */
class BruteForceDetectorTest extends TestCase
{
    private const OWNER_IP = '192.0.2.44';

    protected function defineRoutes($router): void
    {
        $router->post('/sign-in', static fn () => response()->json(['message' => 'No.'], 401))
            ->middleware([RecordFailedAuthentication::class . ':login', EnsureIpIsNotBlocked::class]);
        $router->post('/two-factor', static fn () => response()->json(['message' => 'No.'], 401))
            ->middleware(RecordFailedAuthentication::class . ':two_factor,code_invalid');
        $router->post('/refresh', static fn () => response()->json(['message' => 'No.'], 401))
            ->middleware(RecordFailedAuthentication::class . ':refresh,refresh_token_invalid');
    }

    public function test_an_ip_with_too_many_failures_of_any_kind_is_blocked_and_the_block_announced(): void
    {
        Event::fake([AccessBlocked::class]);
        config(['login-security.block_attempts' => 4, 'login-security.new_ip_block_attempts' => 100]);

        foreach (['a@example.com', 'b@example.com'] as $email) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => $email]);
        }

        $this->assertDatabaseCount('access_blocks', 0);

        $this->fromIp(self::ATTACKER_IP)->postJson('/two-factor');
        $this->fromIp(self::ATTACKER_IP)->postJson('/two-factor');

        $accessBlock = AccessBlock::query()->sole();
        $this->assertSame(AccessBlockType::Ip, $accessBlock->type);
        $this->assertSame(AccessBlockSource::Automatic, $accessBlock->source);
        $this->assertSame(self::ATTACKER_IP, $accessBlock->ip_address);
        $this->assertSame('4 failed sign-ins in 60 minutes.', $accessBlock->reason);
        $this->assertTrue($accessBlock->expires_at->between(now()->addMinutes(60 * 24 - 1), now()->addMinutes(60 * 24 + 1)));
        Event::assertDispatched(AccessBlocked::class, static fn (AccessBlocked $event): bool => $event->accessBlock->is($accessBlock));
    }

    public function test_the_ignored_types_are_recorded_but_never_count(): void
    {
        config(['login-security.block_attempts' => 2, 'login-security.ignored_types' => ['refresh']]);

        foreach (range(1, 5) as $attempt) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/refresh');
        }

        $this->assertDatabaseCount('authentication_attempts', 5);
        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_an_allowlisted_ip_is_never_blocked(): void
    {
        config(['login-security.block_attempts' => 2, 'login-security.never_block_ips' => ['203.0.113.0/24']]);

        foreach (range(1, 5) as $attempt) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => 'a@example.com'])->assertUnauthorized();
        }

        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_wrong_passwords_from_a_new_ip_block_it_and_put_the_account_on_alert(): void
    {
        $user = $this->createUser();

        foreach (range(1, 5) as $attempt) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => 'victim@example.com']);
        }

        $accessBlock = AccessBlock::query()->sole();
        $this->assertStringContainsString('victim@example.com', $accessBlock->reason);
        $this->assertTrue($accessBlock->expires_at->between(now()->addMinutes(59), now()->addMinutes(61)));
        $this->assertSame(self::ATTACKER_IP, resolve(AccountAlert::class)->raisedFrom($user->id));

        $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => 'victim@example.com'])->assertForbidden()->assertJson(['code' => 'ip_blocked']);
    }

    public function test_a_known_ip_is_not_held_to_the_new_ip_rule(): void
    {
        $this->createUser();
        $this->app->instance(SignInHistory::class, new class implements SignInHistory {
            public function isKnownIpAddressForEmail(string $email, string $ipAddress): bool
            {
                return true;
            }

            public function isKnownIpAddressForUser(int|string $userId, string $ipAddress): bool
            {
                return true;
            }
        });

        foreach (range(1, 6) as $attempt) {
            $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => 'victim@example.com']);
        }

        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_one_wrong_password_for_an_account_on_alert_blocks_any_other_ip(): void
    {
        $user = $this->createUser();
        resolve(AccountAlert::class)->raise($user->id, self::ATTACKER_IP, 60);

        $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => 'victim@example.com']);
        $this->assertDatabaseCount('access_blocks', 0);

        $this->fromIp('198.51.100.7')->postJson('/sign-in', ['email' => 'victim@example.com']);

        $accessBlock = AccessBlock::query()->sole();
        $this->assertSame('198.51.100.7', $accessBlock->ip_address);
        $this->assertTrue($accessBlock->expires_at->between(now()->addMinutes(179), now()->addMinutes(181)));
    }

    public function test_a_wrong_password_from_an_ip_the_owner_signs_in_from_is_not_blocked_while_on_alert(): void
    {
        $user = $this->createUser();
        SignIn::query()->create(['user_id' => $user->id, 'ip_address' => self::OWNER_IP]);
        resolve(AccountAlert::class)->raise($user->id, self::ATTACKER_IP, 60);

        $this->fromIp(self::OWNER_IP)->postJson('/sign-in', ['email' => 'victim@example.com'])->assertUnauthorized();

        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_an_ip_whose_only_sign_in_was_denied_is_still_blocked_while_on_alert(): void
    {
        $user = $this->createUser();
        SignIn::query()->create(['user_id' => $user->id, 'ip_address' => self::OWNER_IP, 'denied_at' => now()]);
        resolve(AccountAlert::class)->raise($user->id, self::ATTACKER_IP, 60);

        $this->fromIp(self::OWNER_IP)->postJson('/sign-in', ['email' => 'victim@example.com']);

        $this->assertSame(self::OWNER_IP, AccessBlock::query()->sole()->ip_address);
    }

    public function test_wrong_passwords_spread_over_new_ips_exhaust_the_account_budget(): void
    {
        $user = $this->createUser();
        config(['login-security.new_ip_block_attempts' => 5, 'login-security.account_alert_attempts' => 10]);

        foreach (['198.51.100.1', '198.51.100.2'] as $ipAddress) {
            foreach (range(1, 4) as $attempt) {
                $this->fromIp($ipAddress)->postJson('/sign-in', ['email' => 'victim@example.com']);
            }
        }

        $this->fromIp('198.51.100.3')->postJson('/sign-in', ['email' => 'victim@example.com']);
        $this->assertDatabaseCount('access_blocks', 0);

        $this->fromIp('198.51.100.3')->postJson('/sign-in', ['email' => 'victim@example.com']);

        $accessBlock = AccessBlock::query()->sole();
        $this->assertSame('198.51.100.3', $accessBlock->ip_address);
        $this->assertSame('10 wrong passwords for victim@example.com in 60 minutes from several IP addresses.', $accessBlock->reason);
        $this->assertTrue($accessBlock->expires_at->between(now()->addMinutes(59), now()->addMinutes(61)));
        $this->assertSame('198.51.100.3', resolve(AccountAlert::class)->raisedFrom($user->id));

        $this->fromIp('198.51.100.4')->postJson('/sign-in', ['email' => 'victim@example.com']);
        $this->assertSame(2, AccessBlock::query()->count());
    }

    public function test_the_account_budget_never_blocks_an_ip_the_owner_signs_in_from(): void
    {
        $user = $this->createUser();
        SignIn::query()->create(['user_id' => $user->id, 'ip_address' => self::OWNER_IP]);
        config(['login-security.account_alert_attempts' => 3]);

        foreach (range(1, 5) as $attempt) {
            $this->fromIp(self::OWNER_IP)->postJson('/sign-in', ['email' => 'victim@example.com']);
        }

        $this->assertDatabaseCount('access_blocks', 0);
        $this->assertNull(resolve(AccountAlert::class)->raisedFrom($user->id));
    }

    public function test_an_app_lists_its_own_rules(): void
    {
        config(['login-security.rules' => [BlockEveryEmailAtExample::class]]);

        $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => 'someone@elsewhere.test']);
        $this->assertDatabaseCount('access_blocks', 0);

        $this->fromIp(self::ATTACKER_IP)->postJson('/sign-in', ['email' => 'someone@example.com']);
        $this->assertSame('Example guess', AccessBlock::query()->sole()->reason);
    }
}

class BlockEveryEmailAtExample implements DetectionRule
{
    public function evaluate(AuthenticationAttempt $attempt, string $ipAddress): ?AutomaticBlock
    {
        return str_ends_with((string) $attempt->email, '@example.com') ? new AutomaticBlock('Example guess', 5) : null;
    }
}
