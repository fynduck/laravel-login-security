<?php

namespace Fynduck\LoginSecurity;

use Fynduck\LoginSecurity\Models\AccessBlock;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Fynduck\LoginSecurity\Models\SignIn;
use Illuminate\Database\Eloquent\Model;

/**
 * The models the package works with, as configured in login-security.models.
 */
final class LoginSecurity
{
    /**
     * The attempt type of a password sign-in: the one the per-account rules
     * count, and the one the Failed/Lockout listeners record.
     */
    public const string PASSWORD_ATTEMPT_TYPE = 'login';

    /**
     * login-security.enabled: read on every call, so a test or a config
     * change takes effect at once.
     */
    public static function isEnabled(): bool
    {
        return (bool) config('login-security.enabled', true);
    }

    /**
     * @return class-string<AccessBlock>
     */
    public static function accessBlockModel(): string
    {
        return config('login-security.models.access_block', AccessBlock::class);
    }

    /**
     * @return class-string<AuthenticationAttempt>
     */
    public static function authenticationAttemptModel(): string
    {
        return config('login-security.models.authentication_attempt', AuthenticationAttempt::class);
    }

    /**
     * @return class-string<SignIn>
     */
    public static function signInModel(): string
    {
        return config('login-security.models.sign_in', SignIn::class);
    }

    /**
     * @return class-string<Model>
     */
    public static function userModel(): string
    {
        return config('login-security.models.user') ?? config('auth.providers.users.model');
    }

    /**
     * @return list<string>
     */
    public static function ignoredAttemptTypes(): array
    {
        return array_values((array) config('login-security.ignored_types', []));
    }
}
