<?php

namespace Fynduck\LoginSecurity\Enums;

/**
 * How a recorded attempt ended: refused (401), stopped by the rate limiter
 * (429), or turned away by an IP or account block (403).
 */
enum AuthenticationAttemptOutcome: string
{
    case Failed = 'failed';

    case Throttled = 'throttled';

    case Blocked = 'blocked';
}
