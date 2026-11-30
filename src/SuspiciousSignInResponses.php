<?php

namespace Fynduck\LoginSecurity;

use Fynduck\LoginSecurity\Actions\BlockAccess;
use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Events\SuspiciousSignInRefused;
use Fynduck\LoginSecurity\Exceptions\SignInRefused;
use Fynduck\LoginSecurity\Models\SignIn;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * The automatic responses to a suspicious sign-in in
 * login-security.suspicious_sign_in_responses, all off by default: block
 * the IP, block the account, refuse the sign-in. Setting a block refuses
 * the sign-in too, so a blocked user does not get in this one time.
 */
class SuspiciousSignInResponses
{
    public function __construct(
        private readonly BlockAccess $blockAccess,
        private readonly IpAllowlist $ipAllowlist,
    ) {}

    /**
     * @throws SignInRefused
     */
    public function respond(SignIn $signIn, Authenticatable $user): void
    {
        $responses = (array) config('login-security.suspicious_sign_in_responses', []);
        $riskLevel = $signIn->risk_level;
        $reason = trans('login-security::messages.suspicious_sign_in_block', [
            'level'   => $riskLevel->value,
            'reasons' => implode(' ', array_column($signIn->reasons ?? [], 'reason')),
        ]);

        $isBlocked = false;

        if ($riskLevel->reaches($responses['block_ip_from'] ?? null)) {
            $isBlocked = $this->blockIpAddress($signIn, $reason, (int) ($responses['ip_block_duration_minutes'] ?? 60 * 24)) || $isBlocked;
        }

        if ($riskLevel->reaches($responses['block_account_from'] ?? null)) {
            $this->blockAccess->blockUser($user, $reason, source: AccessBlockSource::Automatic);
            $isBlocked = true;
        }

        if ($isBlocked || $riskLevel->reaches($responses['refuse_from'] ?? null)) {
            $signIn->update(['refused_at' => now()]);
            SuspiciousSignInRefused::dispatch($signIn);

            throw new SignInRefused;
        }
    }

    /**
     * Whether a block was set: not for an allowlisted IP, nor one already
     * blocked.
     */
    private function blockIpAddress(SignIn $signIn, string $reason, int $durationMinutes): bool
    {
        $ipAddress = $signIn->ip_address;

        if ($ipAddress === null || $this->ipAllowlist->contains($ipAddress)) {
            return false;
        }

        if (LoginSecurity::accessBlockModel()::query()->active()->onIpAddress($ipAddress)->exists()) {
            return true;
        }

        $this->blockAccess->blockIpAddress($ipAddress, AccessBlockSource::Automatic, $reason, expiresAt: now()->addMinutes($durationMinutes));

        return true;
    }
}
