<?php

namespace Fynduck\LoginSecurity\Geolocation;

use Fynduck\LoginSecurity\Contracts\GeoLocator;
use GeoIp2\Database\Reader;
use GeoIp2\Exception\AddressNotFoundException;
use MaxMind\Db\Reader\InvalidDatabaseException;

/**
 * A local MaxMind-format city database (.mmdb): DB-IP "IP to City Lite" or
 * MaxMind GeoLite2/GeoIP2 City, read with geoip2/geoip2. Nothing leaves the
 * server. The file is opened on the first lookup of the process.
 */
class MmdbGeoLocator implements GeoLocator
{
    private ?Reader $reader = null;

    public function __construct(private readonly string $databasePath) {}

    public function locate(string $ipAddress): ?Location
    {
        if (filter_var($ipAddress, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return null;
        }

        try {
            $city = $this->reader()->city($ipAddress);
        } catch (AddressNotFoundException|InvalidDatabaseException) {
            return null;
        }

        return new Location(
            countryCode: $city->country->isoCode,
            city: $city->city->name,
            latitude: $city->location->latitude,
            longitude: $city->location->longitude,
        );
    }

    private function reader(): Reader
    {
        return $this->reader ??= new Reader($this->databasePath);
    }
}
