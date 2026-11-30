<?php

namespace Fynduck\LoginSecurity;

/**
 * The IP block a Contracts\DetectionRule asks for: why, and for how long.
 */
final readonly class AutomaticBlock
{
    public function __construct(
        public string $reason,
        public int $durationMinutes,
    ) {}
}
