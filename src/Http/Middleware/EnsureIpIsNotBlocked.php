<?php

namespace Fynduck\LoginSecurity\Http\Middleware;

use Closure;
use Fynduck\LoginSecurity\Exceptions\IpBlocked;
use Fynduck\LoginSecurity\IpAllowlist;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Turns away a request from an IP with an active block (Exceptions\IpBlocked:
 * JSON 403 `ip_blocked` for an API call, back to the form for a form
 * submission, the app's 403 page for a page view), and lets everything
 * through while login-security.enabled is off. Use it on a route or group:
 * `->middleware(EnsureIpIsNotBlocked::class)`.
 * The package puts it before `throttle` in Laravel's middleware priority, so
 * a blocked address spends no rate-limit budget.
 */
class EnsureIpIsNotBlocked
{
    public function __construct(private readonly IpAllowlist $ipAllowlist) {}

    /**
     * @throws IpBlocked
     */
    public function handle(Request $request, Closure $next): Response
    {
        $ipAddress = $request->ip();

        if (
            LoginSecurity::isEnabled()
            && $ipAddress !== null
            && ! $this->ipAllowlist->contains($ipAddress)
            && LoginSecurity::accessBlockModel()::query()->active()->onIpAddress($ipAddress)->exists()
        ) {
            throw new IpBlocked;
        }

        return $next($request);
    }
}
