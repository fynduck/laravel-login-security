<?php

namespace Fynduck\LoginSecurity\Exceptions;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * The request comes from an IP with an active block
 * (Http\Middleware\EnsureIpIsNotBlocked). An HTTP 403, answered the way
 * the request expects:
 * - an API call (`expectsJson()`): JSON 403 `ip_blocked`;
 * - a form submission (an Inertia form too): back to the form with the
 *   message on `email`;
 * - a page view: the app's 403 error page (`errors/403`, or whatever its
 *   exception handler renders, such as an Inertia error page).
 */
class IpBlocked extends HttpException
{
    public const CODE = 'ip_blocked';

    public function __construct()
    {
        parent::__construct(Response::HTTP_FORBIDDEN, trans('login-security::messages.ip_blocked'));
    }

    /**
     * False hands a page view to the app's exception handler.
     */
    public function render(Request $request): Response|RedirectResponse|false
    {
        if ($request->expectsJson()) {
            return response()->json(['message' => $this->getMessage(), 'code' => self::CODE], Response::HTTP_FORBIDDEN);
        }

        if ($request->isMethodSafe()) {
            return false;
        }

        return back()->withInput($request->except('password', 'password_confirmation'))->withErrors(['email' => $this->getMessage()]);
    }
}
