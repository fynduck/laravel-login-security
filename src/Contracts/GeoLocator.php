<?php

namespace Fynduck\LoginSecurity\Contracts;

use Fynduck\LoginSecurity\Geolocation\Location;

/**
 * Where an IP address is. The package binds Geolocation\MmdbGeoLocator when
 * login-security.geolocation.database_path names a file, and
 * Geolocation\NullGeoLocator otherwise; an app may bind its own.
 */
interface GeoLocator
{
    /**
     * Null for private and reserved addresses, and for addresses the
     * database does not know.
     */
    public function locate(string $ipAddress): ?Location;
}
