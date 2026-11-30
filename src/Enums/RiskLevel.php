<?php

namespace Fynduck\LoginSecurity\Enums;

/**
 * How suspicious a successful sign-in is, from its score and
 * login-security.risk_levels: `low` below `medium`, then `medium`, then
 * `high`.
 */
enum RiskLevel: string
{
    case Low = 'low';

    case Medium = 'medium';

    case High = 'high';

    public static function fromScore(int $score): self
    {
        return match (true) {
            $score >= (int) config('login-security.risk_levels.high', 70)   => self::High,
            $score >= (int) config('login-security.risk_levels.medium', 25) => self::Medium,
            default                                                         => self::Low,
        };
    }

    public function isSuspicious(): bool
    {
        return $this !== self::Low;
    }
}
