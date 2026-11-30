<?php

namespace Fynduck\LoginSecurity;

use Fynduck\LoginSecurity\Actions\BlockAccess;
use Fynduck\LoginSecurity\Contracts\DetectionRule;
use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Models\AccessBlock;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Illuminate\Contracts\Container\Container;

/**
 * Blocks an IP automatically after a recorded failure, by the first rule in
 * login-security.rules it breaks (the defaults in Rules: the longest block
 * first, with the default durations). An allowlisted IP (IpAllowlist) and
 * one already blocked are left alone.
 *
 * The block is announced with Events\AccessBlocked.
 */
class BruteForceDetector
{
    public function __construct(
        private readonly Container $container,
        private readonly IpAllowlist $ipAllowlist,
        private readonly BlockAccess $blockAccess,
    ) {}

    /**
     * Called after each recorded failure; returns the block it created, if any.
     */
    public function inspect(AuthenticationAttempt $attempt): ?AccessBlock
    {
        $ipAddress = $attempt->ip_address;

        if ($ipAddress === null || $this->ipAllowlist->contains($ipAddress)) {
            return null;
        }

        if (LoginSecurity::accessBlockModel()::query()->active()->onIpAddress($ipAddress)->exists()) {
            return null;
        }

        foreach ((array) config('login-security.rules') as $ruleClass) {
            /** @var DetectionRule $rule */
            $rule = $this->container->make($ruleClass);
            $automaticBlock = $rule->evaluate($attempt, $ipAddress);

            if ($automaticBlock instanceof AutomaticBlock) {
                return $this->blockAccess->blockIpAddress(
                    $ipAddress,
                    AccessBlockSource::Automatic,
                    reason: $automaticBlock->reason,
                    expiresAt: now()->addMinutes($automaticBlock->durationMinutes),
                );
            }
        }

        return null;
    }
}
