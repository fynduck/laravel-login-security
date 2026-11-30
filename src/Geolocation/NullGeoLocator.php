<?php

namespace Fynduck\LoginSecurity\Geolocation;

use Fynduck\LoginSecurity\Contracts\GeoLocator;

/**
 * No geolocation database: no address has a known location, so the country
 * and travel checks pass.
 */
class NullGeoLocator implements GeoLocator
{
    public function locate(string $ipAddress): ?Location
    {
        return null;
    }
}
