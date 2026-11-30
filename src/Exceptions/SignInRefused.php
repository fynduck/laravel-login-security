<?php

namespace Fynduck\LoginSecurity\Exceptions;

use Exception;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * A suspicious sign-in refused by login-security.suspicious_sign_in_responses
 * (SuspiciousSignInResponses): the user is not logged in. A JSON request
 * gets 403 `sign_in_refused`; a form sign-in goes back with the message on
 * `email`.
 */
class SignInRefused extends Exception
{
    public function __construct()
    {
        parent::__construct(trans('login-security::messages.sign_in_refused'));
    }

    public function render(Request $request): Response
    {
        if ($request->expectsJson()) {
            return response()->json(['message' => $this->getMessage(), 'code' => 'sign_in_refused'], Response::HTTP_FORBIDDEN);
        }

        return back()->withInput($request->only('email'))->withErrors(['email' => $this->getMessage()]);
    }
}
