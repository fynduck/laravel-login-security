<?php

namespace Fynduck\LoginSecurity\Contracts;

use Fynduck\LoginSecurity\AutomaticBlock;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;

/**
 * One rule of BruteForceDetector, listed in login-security.rules (order is
 * priority). Asked after each recorded failure from an IP that is neither
 * allowlisted nor already blocked; returns the block the IP deserves, or
 * null to let the next rule decide.
 */
interface DetectionRule
{
    public function evaluate(AuthenticationAttempt $attempt, string $ipAddress): ?AutomaticBlock;
}
