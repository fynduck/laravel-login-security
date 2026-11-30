<?php

namespace Fynduck\LoginSecurity\Tests\Fixtures;

use Fynduck\LoginSecurity\Contracts\GeoLocator;
use Fynduck\LoginSecurity\Geolocation\Location;

/**
 * Known places for the test IPs.
 */
class FakeGeoLocator implements GeoLocator
{
    public const CHISINAU = '89.28.0.1';

    public const CHISINAU_OTHER_NETWORK = '89.28.0.2';

    public const BALTI = '89.28.9.9';

    public const FRANKFURT = '46.4.0.1';

    public const NEW_YORK = '8.8.4.4';

    public function locate(string $ipAddress): ?Location
    {
        return match ($ipAddress) {
            self::CHISINAU, self::CHISINAU_OTHER_NETWORK => new Location('MD', 'Chisinau', 47.0105, 28.8638),
            self::BALTI                                  => new Location('MD', 'Balti', 47.7615, 27.9291),
            self::FRANKFURT                              => new Location('DE', 'Frankfurt am Main', 50.1109, 8.6821),
            self::NEW_YORK                               => new Location('US', 'New York', 40.7128, -74.0060),
            default                                      => null,
        };
    }
}
