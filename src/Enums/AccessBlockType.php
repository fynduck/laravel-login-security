<?php

namespace Fynduck\LoginSecurity\Enums;

/**
 * What an access block shuts out: every sign-in from one IP address, or
 * every token for one account wherever it signs in from.
 */
enum AccessBlockType: string
{
    case Ip = 'ip';

    case User = 'user';
}
