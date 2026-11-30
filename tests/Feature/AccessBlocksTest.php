<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Actions\BlockAccess;
use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Events\AccessBlocked;
use Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked;
use Fynduck\LoginSecurity\Models\AccessBlock;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Support\Facades\Event;
use RuntimeException;

/**
 * Setting, enforcing and lifting blocks: BlockAccess, EnsureIpIsNotBlocked,
 * HasAccessBlocks and `security:unblock`.
 */
class AccessBlocksTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        $router->get('/ip-check', static fn () => response()->noContent())->middleware(EnsureIpIsNotBlocked::class);
    }

    public function test_an_ip_block_turns_the_address_away_until_it_expires_or_is_lifted(): void
    {
        $accessBlock = resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Manual, 'By hand', expiresAt: now()->addHour());

        $this->fromIp(self::ATTACKER_IP)->getJson('/ip-check')->assertForbidden()->assertJson(['code' => 'ip_blocked']);
        $this->fromIp('198.51.100.7')->getJson('/ip-check')->assertNoContent();

        $this->travel(61)->minutes();
        $this->fromIp(self::ATTACKER_IP)->getJson('/ip-check')->assertNoContent();
        $this->assertSame('expired', $accessBlock->fresh()->status());
    }

    public function test_an_allowlisted_ip_is_never_turned_away_by_an_old_block(): void
    {
        resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Manual);
        config(['login-security.never_block_ips' => [self::ATTACKER_IP]]);

        $this->fromIp(self::ATTACKER_IP)->getJson('/ip-check')->assertNoContent();
    }

    public function test_an_account_block_shows_on_the_user_until_it_is_lifted(): void
    {
        $user = $this->createUser();
        $admin = $this->createUser('admin@example.com');

        $accessBlock = resolve(BlockAccess::class)->blockUser($user, 'Compromised', $admin);

        $this->assertTrue($user->isBlocked());
        $this->assertSame($admin->id, $accessBlock->blocked_by);
        $this->assertTrue($accessBlock->blockedBy->is($admin));

        $accessBlock->unblock($admin);

        $this->assertFalse($user->fresh()->isBlocked());
        $this->assertSame('unblocked', $accessBlock->fresh()->status());
    }

    public function test_a_listener_that_fails_rolls_the_block_back(): void
    {
        Event::listen(AccessBlocked::class, static fn () => throw new RuntimeException('Sessions could not be revoked.'));

        try {
            resolve(BlockAccess::class)->blockUser($this->createUser());
            $this->fail('The listener failure was swallowed.');
        } catch (RuntimeException) {
        }

        $this->assertDatabaseCount('access_blocks', 0);
    }

    public function test_the_unblock_command_lifts_every_active_block_on_an_ip_or_an_account(): void
    {
        $user = $this->createUser();
        resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Automatic);
        resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Manual);
        resolve(BlockAccess::class)->blockUser($user);

        $this->artisan('security:unblock', ['target' => self::ATTACKER_IP])->expectsOutput('Lifted 2 blocks on ' . self::ATTACKER_IP . '.')->assertSuccessful();
        $this->artisan('security:unblock', ['target' => 'victim@example.com'])->expectsOutput('Lifted 1 block on victim@example.com.')->assertSuccessful();
        $this->artisan('security:unblock', ['target' => 'nobody@example.com'])->assertFailed();

        $this->assertSame(0, AccessBlock::query()->active()->count());
    }
}
