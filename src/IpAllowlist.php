<?php

namespace Fynduck\LoginSecurity;

use Symfony\Component\HttpFoundation\IpUtils;

/**
 * The IPs and ranges in login-security.never_block_ips: never blocked,
 * neither by BruteForceDetector nor by an admin, and never turned away by an
 * old block.
 */
class IpAllowlist
{
    public function contains(string $ipAddress): bool
    {
        $allowed = config('login-security.never_block_ips');

        return $allowed !== [] && IpUtils::checkIp($ipAddress, $allowed);
    }
}
