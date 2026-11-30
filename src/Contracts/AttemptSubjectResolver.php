<?php

namespace Fynduck\LoginSecurity\Contracts;

use Illuminate\Http\Request;

/**
 * Who a sign-in request is about — the email as typed, lowercased, and the
 * account it names — worked out before the request runs (a flow may use up
 * what identifies the account, such as a one-time challenge). The default,
 * Defaults\EmailFromRequest, reads the `email` field; an app with other
 * flows binds its own.
 */
interface AttemptSubjectResolver
{
    /**
     * @return array{email: ?string, user_id: int|string|null}
     */
    public function subjectOf(Request $request, string $type): array;
}
