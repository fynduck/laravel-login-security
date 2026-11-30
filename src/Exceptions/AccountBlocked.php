<?php

namespace Fynduck\LoginSecurity\Exceptions;

use Exception;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * The account has an active block: thrown by Listeners\RefuseBlockedAccount
 * when the credentials checked out (the Validated event), so the sign-in
 * stops before the user is logged in or given a token. A JSON request gets
 * 403 `account_blocked`; a form sign-in goes back with the message on
 * `email`.
 */
class AccountBlocked extends Exception
{
    public function __construct()
    {
        parent::__construct(trans('login-security::messages.account_blocked'));
    }

    public function render(Request $request): Response
    {
        if ($request->expectsJson()) {
            return response()->json(['message' => $this->getMessage(), 'code' => 'account_blocked'], Response::HTTP_FORBIDDEN);
        }

        return back()->withInput($request->only('email'))->withErrors(['email' => $this->getMessage()]);
    }
}
