<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Contracts\GeoLocator;
use Fynduck\LoginSecurity\Geolocation\MmdbGeoLocator;
use Fynduck\LoginSecurity\Geolocation\NullGeoLocator;
use Fynduck\LoginSecurity\Tests\TestCase;

/**
 * The real database is too large for the repository: set
 * LOGIN_SECURITY_TEST_MMDB to a DB-IP City Lite or GeoLite2 City file to
 * run the lookup test.
 */
class MmdbGeoLocatorTest extends TestCase
{
    public function test_without_a_database_nothing_is_located(): void
    {
        $this->assertInstanceOf(NullGeoLocator::class, resolve(GeoLocator::class));
        $this->assertNull(resolve(GeoLocator::class)->locate('8.8.8.8'));
    }

    public function test_a_configured_database_is_used_and_private_addresses_are_never_looked_up(): void
    {
        $databasePath = $this->mmdbFilePath();
        config(['login-security.geolocation.database_path' => $databasePath]);
        $this->app->forgetInstance(GeoLocator::class);

        $geoLocator = resolve(GeoLocator::class);
        $location = $geoLocator->locate('8.8.8.8');

        $this->assertInstanceOf(MmdbGeoLocator::class, $geoLocator);
        $this->assertSame('US', $location?->countryCode);
        $this->assertNotNull($location->latitude);
        $this->assertNull($geoLocator->locate('10.0.0.1'));
        $this->assertNull($geoLocator->locate('127.0.0.1'));
        $this->assertNull($geoLocator->locate('not an ip'));
    }

    private function mmdbFilePath(): string
    {
        $databasePath = getenv('LOGIN_SECURITY_TEST_MMDB');

        if (! is_string($databasePath) || ! is_file($databasePath)) {
            $this->markTestSkipped('LOGIN_SECURITY_TEST_MMDB does not name a .mmdb file.');
        }

        return $databasePath;
    }
}
