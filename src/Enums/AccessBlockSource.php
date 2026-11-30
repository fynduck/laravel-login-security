<?php

namespace Fynduck\LoginSecurity\Enums;

/**
 * Who created an access block: the brute-force detector, or an admin.
 */
enum AccessBlockSource: string
{
    case Automatic = 'automatic';

    case Manual = 'manual';
}
