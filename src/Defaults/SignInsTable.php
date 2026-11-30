<?php

namespace Fynduck\LoginSecurity\Defaults;

use Fynduck\LoginSecurity\Contracts\SignInHistory;
use Fynduck\LoginSecurity\LoginSecurity;

/**
 * The default sign-in history: the package's sign_ins table. An IP the
 * account has a recorded sign-in from, neither refused nor denied, is known
 * to it.
 */
class SignInsTable implements SignInHistory
{
    public function isKnownIpAddressForEmail(string $email, string $ipAddress): bool
    {
        $userModel = LoginSecurity::userModel();
        $user = new $userModel;

        return LoginSecurity::signInModel()::query()
            ->where('ip_address', $ipAddress)
            ->whereNull('refused_at')
            ->whereNull('denied_at')
            ->whereIn('user_id', $userModel::query()->select($user->getKeyName())->where('email', $email))
            ->exists();
    }

    public function isKnownIpAddressForUser(int|string $userId, string $ipAddress): bool
    {
        return LoginSecurity::signInModel()::query()
            ->where('user_id', $userId)
            ->where('ip_address', $ipAddress)
            ->whereNull('refused_at')
            ->whereNull('denied_at')
            ->exists();
    }
}
