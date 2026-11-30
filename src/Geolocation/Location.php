<?php

namespace Fynduck\LoginSecurity\Geolocation;

/**
 * Where an IP address is, as far as the geolocation database knows.
 */
final readonly class Location
{
    public function __construct(
        public ?string $countryCode,
        public ?string $city,
        public ?float $latitude,
        public ?float $longitude,
    ) {}
}
