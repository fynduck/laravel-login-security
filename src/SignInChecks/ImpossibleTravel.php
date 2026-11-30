<?php

namespace Fynduck\LoginSecurity\SignInChecks;

use Fynduck\LoginSecurity\Contracts\SignInCheck;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\SignIn;

/**
 * The account's previous located sign-in is too far away to have travelled
 * from since: faster than login-security.impossible_travel.max_speed_kmh,
 * over at least min_distance_km.
 */
class ImpossibleTravel implements SignInCheck
{
    private const EARTH_RADIUS_KM = 6371.0;

    public function evaluate(SignIn $signIn): ?string
    {
        if (! $signIn->hasCoordinates()) {
            return null;
        }

        $previous = LoginSecurity::signInModel()::query()
            ->earlierThan($signIn)
            ->whereNotNull('latitude')
            ->whereNotNull('longitude')
            ->latest('created_at')
            ->first();

        if ($previous === null) {
            return null;
        }

        $distanceKm = $this->distanceKm($previous->latitude, $previous->longitude, $signIn->latitude, $signIn->longitude);

        if ($distanceKm < (float) config('login-security.impossible_travel.min_distance_km', 300)) {
            return null;
        }

        $hours = max($previous->created_at->diffInSeconds($signIn->created_at, true), 1) / 3600;

        if ($distanceKm / $hours <= (float) config('login-security.impossible_travel.max_speed_kmh', 900)) {
            return null;
        }

        return trans('login-security::messages.impossible_travel', [
            'distance' => (int) round($distanceKm),
            'from'     => $previous->place(),
            'minutes'  => (int) round($hours * 60),
        ]);
    }

    /**
     * Great-circle distance (haversine).
     */
    private function distanceKm(float $fromLatitude, float $fromLongitude, float $toLatitude, float $toLongitude): float
    {
        $latitudeDelta = deg2rad($toLatitude - $fromLatitude);
        $longitudeDelta = deg2rad($toLongitude - $fromLongitude);

        $haversine = sin($latitudeDelta / 2) ** 2
            + cos(deg2rad($fromLatitude)) * cos(deg2rad($toLatitude)) * sin($longitudeDelta / 2) ** 2;

        return 2 * self::EARTH_RADIUS_KM * asin(min(1.0, sqrt($haversine)));
    }
}
