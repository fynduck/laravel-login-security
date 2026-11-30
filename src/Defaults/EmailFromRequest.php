<?php

namespace Fynduck\LoginSecurity\Defaults;

use Fynduck\LoginSecurity\Contracts\AttemptSubjectResolver;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Http\Request;
use Illuminate\Support\Str;

/**
 * The `email` field of the request, lowercased, and the account of the user
 * model with that email, whatever the attempt type.
 */
class EmailFromRequest implements AttemptSubjectResolver
{
    public function subjectOf(Request $request, string $type): array
    {
        $email = $request->input('email');

        if (! is_string($email) || trim($email) === '') {
            return ['email' => null, 'user_id' => null];
        }

        $userModel = LoginSecurity::userModel();

        return [
            'email'   => mb_substr(Str::lower(trim($email)), 0, 255),
            'user_id' => $userModel::query()->where('email', $email)->value((new $userModel)->getKeyName()),
        ];
    }
}
