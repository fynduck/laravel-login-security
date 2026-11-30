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

    /**
     * Whether this level reaches the given one; a null or unknown level
     * (a response switched off) is never reached.
     */
    public function reaches(self|string|null $level): bool
    {
        $level = is_string($level) ? self::tryFrom($level) : $level;

        return $level !== null && $this->rank() >= $level->rank();
    }

    private function rank(): int
    {
        return match ($this) {
            self::Low    => 0,
            self::Medium => 1,
            self::High   => 2,
        };
    }
}
