<?php

namespace Fynduck\LoginSecurity;

use Fynduck\LoginSecurity\Contracts\GeoLocator;
use Fynduck\LoginSecurity\Contracts\SignInCheck;
use Fynduck\LoginSecurity\Enums\RiskLevel;
use Fynduck\LoginSecurity\Events\SuspiciousSignInDetected;
use Fynduck\LoginSecurity\Exceptions\SignInRefused;
use Fynduck\LoginSecurity\Models\SignIn;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;

use function donatj\UserAgent\parse_user_agent;

/**
 * Records a successful sign-in in sign_ins with its device and location,
 * runs the checks in login-security.sign_in_checks against the account's
 * earlier sign-ins, dispatches SuspiciousSignInDetected from `medium` risk
 * up, and applies the configured responses (SuspiciousSignInResponses),
 * which may refuse the sign-in. Called by Listeners\RecordSignIn on Laravel's Login event, or by
 * an app with its own sign-in after a fresh sign-in (not on a token refresh).
 */
class SignInRecorder
{
    private const MAXIMUM_SCORE = 100;

    public function __construct(
        private readonly Container $container,
        private readonly GeoLocator $geoLocator,
        private readonly SuspiciousSignInResponses $suspiciousSignInResponses,
    ) {}

    /**
     * Null while login-security.enabled is off.
     *
     * @throws SignInRefused when a configured response refuses the sign-in
     */
    public function record(Authenticatable $user, Request $request): ?SignIn
    {
        if (! LoginSecurity::isEnabled()) {
            return null;
        }

        $ipAddress = $this->truncate($request->ip(), 45);
        $userAgent = $this->truncate($request->userAgent(), 512);
        $location = $ipAddress !== null ? $this->geoLocator->locate($ipAddress) : null;

        $signIn = LoginSecurity::signInModel()::query()->create([
            'user_id'      => $user->getAuthIdentifier(),
            'ip_address'   => $ipAddress,
            'user_agent'   => $userAgent,
            'device'       => $this->device($userAgent),
            'country_code' => $location?->countryCode,
            'city'         => $this->truncate($location?->city, 128),
            'latitude'     => $location?->latitude,
            'longitude'    => $location?->longitude,
            'risk_score'   => 0,
            'risk_level'   => RiskLevel::Low,
        ]);

        // An account's first sign-in has nothing to be unusual against.
        if (! LoginSecurity::signInModel()::query()->earlierThan($signIn)->exists()) {
            return $signIn;
        }

        $reasons = $this->reasons($signIn);
        $score = min(self::MAXIMUM_SCORE, array_sum(array_column($reasons, 'score')));

        $signIn->update([
            'risk_score' => $score,
            'risk_level' => RiskLevel::fromScore($score),
            'reasons'    => $reasons === [] ? null : $reasons,
        ]);

        if ($signIn->risk_level->isSuspicious()) {
            SuspiciousSignInDetected::dispatch($signIn);
            $this->suspiciousSignInResponses->respond($signIn, $user);
        }

        return $signIn;
    }

    /**
     * @return list<array{check: string, reason: string, score: int}>
     */
    private function reasons(SignIn $signIn): array
    {
        $reasons = [];

        foreach ((array) config('login-security.sign_in_checks', []) as $checkClass => $score) {
            /** @var SignInCheck $check */
            $check = $this->container->make($checkClass);
            $reason = $check->evaluate($signIn);

            if ($reason !== null) {
                $reasons[] = ['check' => class_basename($checkClass), 'reason' => $reason, 'score' => (int) $score];
            }
        }

        return $reasons;
    }

    /**
     * "Chrome on Windows", just the browser or platform when only one is
     * known, or null.
     */
    private function device(?string $userAgent): ?string
    {
        if ($userAgent === null) {
            return null;
        }

        $parsed = parse_user_agent($userAgent);
        $browser = $parsed['browser'] ?? null;
        $platform = $parsed['platform'] ?? null;

        $device = $browser !== null && $platform !== null ? "{$browser} on {$platform}" : ($browser ?? $platform);

        return $this->truncate($device, 128);
    }

    private function truncate(?string $value, int $maxLength): ?string
    {
        return $value !== null && $value !== '' ? mb_substr($value, 0, $maxLength) : null;
    }
}
