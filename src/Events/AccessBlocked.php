<?php

namespace Fynduck\LoginSecurity\Events;

use Fynduck\LoginSecurity\Models\AccessBlock;
use Illuminate\Foundation\Events\Dispatchable;

/**
 * An IP or an account was just blocked (Actions\BlockAccess), by an admin or
 * by BruteForceDetector. The package stops here: what the app does about a
 * block — revoking the account's sessions, mailing the admins — is the
 * app's own listener.
 *
 * Dispatched inside the transaction that writes the block, so a listener
 * that fails rolls the block back with it.
 */
class AccessBlocked
{
    use Dispatchable;

    public function __construct(public readonly AccessBlock $accessBlock) {}
}
