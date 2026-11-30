<?php

namespace Fynduck\LoginSecurity\Actions;

use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Events\SignInDenied;
use Fynduck\LoginSecurity\IpAllowlist;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\SignIn;
use Illuminate\Support\Facades\DB;

/**
 * The account owner says a sign-in was not them. The app wires how they
 * say it (a signed link in its own email, a button on its devices page) and
 * calls this. The sign-in is marked denied, so its device, IP and country
 * are never treated as known; login-security.denied_sign_in_responses may
 * block its IP and the account; SignInDenied lets the app do the rest.
 * Denying twice changes nothing.
 */
class DenySignIn
{
    public function __construct(
        private readonly BlockAccess $blockAccess,
        private readonly IpAllowlist $ipAllowlist,
    ) {}

    public function deny(SignIn $signIn): void
    {
        if ($signIn->denied_at !== null) {
            return;
        }

        $responses = (array) config('login-security.denied_sign_in_responses', []);
        $reason = trans('login-security::messages.denied_sign_in_block');

        DB::transaction(function () use ($signIn, $responses, $reason): void {
            $signIn->update(['denied_at' => now()]);

            $ipAddress = $signIn->ip_address;
            $blocksIp = ($responses['block_ip'] ?? false)
                && $ipAddress !== null
                && ! $this->ipAllowlist->contains($ipAddress)
                && ! LoginSecurity::accessBlockModel()::query()->active()->onIpAddress($ipAddress)->exists();

            if ($blocksIp) {
                $this->blockAccess->blockIpAddress($ipAddress, AccessBlockSource::Automatic, $reason, expiresAt: now()->addMinutes((int) ($responses['ip_block_duration_minutes'] ?? 60 * 24)));
            }

            if (($responses['block_account'] ?? false) && $signIn->user !== null) {
                $this->blockAccess->blockUser($signIn->user, $reason, source: AccessBlockSource::Automatic);
            }

            SignInDenied::dispatch($signIn);
        });
    }
}
