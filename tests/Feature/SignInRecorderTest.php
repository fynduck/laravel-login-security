<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Contracts\GeoLocator;
use Fynduck\LoginSecurity\Enums\RiskLevel;
use Fynduck\LoginSecurity\Events\SuspiciousSignInDetected;
use Fynduck\LoginSecurity\Models\SignIn;
use Fynduck\LoginSecurity\SignInRecorder;
use Fynduck\LoginSecurity\Tests\Fixtures\FakeGeoLocator;
use Fynduck\LoginSecurity\Tests\Fixtures\User;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;

/**
 * A successful sign-in is recorded with its device and location and scored
 * against the account's earlier sign-ins: new device 25, new IP 10, new
 * country 30, impossible travel 40; medium from 25, high from 70.
 */
class SignInRecorderTest extends TestCase
{
    private const CHROME_ON_WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';

    private const FIREFOX_ON_LINUX = 'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0';

    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        $this->app->instance(GeoLocator::class, new FakeGeoLocator);
        $this->user = $this->createUser();
        Event::fake([SuspiciousSignInDetected::class]);
    }

    public function test_the_first_sign_in_is_recorded_with_device_and_location_and_never_flagged(): void
    {
        $signIn = $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);

        $this->assertSame($this->user->id, $signIn->user_id);
        $this->assertSame('Chrome on Windows', $signIn->device);
        $this->assertSame('MD', $signIn->country_code);
        $this->assertSame('Chisinau', $signIn->city);
        $this->assertSame(47.0105, $signIn->fresh()->latitude);
        $this->assertSame(0, $signIn->risk_score);
        $this->assertSame(RiskLevel::Low, $signIn->risk_level);
        $this->assertNull($signIn->reasons);
        Event::assertNotDispatched(SuspiciousSignInDetected::class);
    }

    public function test_the_same_device_ip_and_country_again_is_low(): void
    {
        $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);

        $signIn = $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);

        $this->assertSame(0, $signIn->risk_score);
        Event::assertNotDispatched(SuspiciousSignInDetected::class);
    }

    public function test_a_new_ip_alone_is_low_and_a_new_device_is_medium(): void
    {
        $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);

        $newIp = $this->signIn(FakeGeoLocator::CHISINAU_OTHER_NETWORK, self::CHROME_ON_WINDOWS);
        $this->assertSame(10, $newIp->risk_score);
        $this->assertSame(RiskLevel::Low, $newIp->risk_level);
        Event::assertNotDispatched(SuspiciousSignInDetected::class);

        $newDevice = $this->signIn(FakeGeoLocator::CHISINAU, self::FIREFOX_ON_LINUX);
        $this->assertSame(25, $newDevice->risk_score);
        $this->assertSame(RiskLevel::Medium, $newDevice->risk_level);
        $this->assertSame([['check' => 'NewDevice', 'reason' => 'New device: Firefox on Linux.', 'score' => 25]], $newDevice->reasons);
        Event::assertDispatched(SuspiciousSignInDetected::class, static fn (SuspiciousSignInDetected $event): bool => $event->signIn->is($newDevice));
    }

    public function test_a_new_country_on_a_new_device_far_away_minutes_later_is_high_and_capped(): void
    {
        $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);
        $this->travel(20)->minutes();

        $signIn = $this->signIn(FakeGeoLocator::NEW_YORK, self::FIREFOX_ON_LINUX);

        $this->assertSame(['NewDevice', 'NewIpAddress', 'NewCountry', 'ImpossibleTravel'], array_column($signIn->reasons, 'check'));
        $this->assertSame(100, $signIn->risk_score, '25 + 10 + 30 + 40 is capped at 100');
        $this->assertSame(RiskLevel::High, $signIn->risk_level);
        $this->assertStringContainsString('(Chisinau, MD) in 20 minutes', $signIn->reasons[3]['reason']);
    }

    public function test_travel_is_possible_with_enough_time_or_too_short_a_distance(): void
    {
        $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);
        $this->travel(5)->minutes();

        $nearby = $this->signIn(FakeGeoLocator::BALTI, self::CHROME_ON_WINDOWS);
        $this->assertNotContains('ImpossibleTravel', array_column($nearby->reasons ?? [], 'check'), 'about 110 km is under the minimum distance');

        $this->travel(4)->hours();
        $flown = $this->signIn(FakeGeoLocator::FRANKFURT, self::CHROME_ON_WINDOWS);
        $this->assertSame(['NewIpAddress', 'NewCountry'], array_column($flown->reasons, 'check'), 'about 1,500 km in 4 hours is a flight');
    }

    public function test_a_denied_sign_in_does_not_make_its_device_known(): void
    {
        $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);
        $denied = $this->signIn(FakeGeoLocator::CHISINAU, self::FIREFOX_ON_LINUX);
        $denied->update(['denied_at' => now()]);

        $signIn = $this->signIn(FakeGeoLocator::CHISINAU, self::FIREFOX_ON_LINUX);

        $this->assertContains('NewDevice', array_column($signIn->reasons, 'check'));
    }

    public function test_another_accounts_sign_ins_do_not_count(): void
    {
        $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);
        $otherUser = $this->createUser('other@example.com');
        $this->signIn(FakeGeoLocator::FRANKFURT, self::FIREFOX_ON_LINUX, $otherUser);
        $this->travel(1)->days();

        $signIn = $this->signIn(FakeGeoLocator::FRANKFURT, self::FIREFOX_ON_LINUX);

        $this->assertSame(['NewDevice', 'NewIpAddress', 'NewCountry'], array_column($signIn->reasons, 'check'));
    }

    public function test_the_checks_and_their_scores_come_from_config(): void
    {
        config(['login-security.sign_in_checks' => [\Fynduck\LoginSecurity\SignInChecks\NewIpAddress::class => 80]]);
        $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);

        $signIn = $this->signIn(FakeGeoLocator::FRANKFURT, self::FIREFOX_ON_LINUX);

        $this->assertSame([['check' => 'NewIpAddress', 'reason' => 'New IP address: ' . FakeGeoLocator::FRANKFURT . '.', 'score' => 80]], $signIn->reasons);
        $this->assertSame(RiskLevel::High, $signIn->risk_level);
    }

    public function test_an_unknown_location_or_device_passes_those_checks(): void
    {
        $this->signIn('10.0.0.1', null);

        $signIn = $this->signIn('10.0.0.1', null);

        $this->assertNull($signIn->country_code);
        $this->assertNull($signIn->device);
        $this->assertSame(0, $signIn->risk_score);
    }

    public function test_switched_off_nothing_is_recorded(): void
    {
        config(['login-security.enabled' => false]);

        $this->assertNull(resolve(SignInRecorder::class)->record($this->user, Request::create('/login', 'POST')));
        $this->assertDatabaseCount('sign_ins', 0);
    }

    public function test_old_sign_ins_are_pruned(): void
    {
        $old = $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);
        $this->travel(366)->days();
        $recent = $this->signIn(FakeGeoLocator::CHISINAU, self::CHROME_ON_WINDOWS);

        $this->artisan('model:prune', ['--model' => [SignIn::class]])->assertSuccessful();

        $this->assertModelMissing($old);
        $this->assertModelExists($recent);
    }

    private function signIn(string $ipAddress, ?string $userAgent, ?User $user = null): SignIn
    {
        $request = Request::create('/login', 'POST', server: ['REMOTE_ADDR' => $ipAddress]);
        $request->headers->remove('User-Agent');

        if ($userAgent !== null) {
            $request->headers->set('User-Agent', $userAgent);
        }

        return resolve(SignInRecorder::class)->record($user ?? $this->user, $request);
    }
}
