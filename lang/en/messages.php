<?php

return [

    'account_blocked'            => 'This account is blocked. Contact an administrator.',
    'ip_blocked'                 => 'Access from your network is blocked after too many failed sign-in attempts. Try again later or contact an administrator.',
    'automatic_block_reason'     => ':attempts failed sign-ins in :minutes minutes.',
    'new_ip_block_reason'        => ':attempts wrong passwords for :email in :minutes minutes from an IP address it never signed in from.',
    'account_alert_block_reason' => 'Wrong password for :email while it was on alert after failed sign-ins from another IP address.',
    'unblocked'                  => '{0} No active block on :target.|{1} Lifted 1 block on :target.|[2,*] Lifted :count blocks on :target.',
    'unknown_target'             => 'No account uses :target, and it is not an IP address.',

];
