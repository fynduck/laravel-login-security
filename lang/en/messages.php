<?php

return [

    'account_blocked'               => 'This account is blocked. Contact an administrator.',
    'ip_blocked'                    => 'Access from your network is blocked after too many failed sign-in attempts. Try again later or contact an administrator.',
    'automatic_block_reason'        => ':attempts failed sign-ins in :minutes minutes.',
    'new_ip_block_reason'           => ':attempts wrong passwords for :email in :minutes minutes from an IP address it never signed in from.',
    'account_alert_block_reason'    => 'Wrong password for :email while it was on alert after failed sign-ins from another IP address.',
    'account_guessing_block_reason' => ':attempts wrong passwords for :email in :minutes minutes from several IP addresses.',
    'unblocked'                     => '{0} No active block on :target.|{1} Lifted 1 block on :target.|[2,*] Lifted :count blocks on :target.',
    'new_device'                    => 'New device: :device.',
    'new_ip_address'                => 'New IP address: :ip.',
    'new_country'                   => 'New country: :country.',
    'impossible_travel'             => ':distance km from the previous sign-in (:from) in :minutes minutes.',
    'sign_in_refused'               => 'This sign-in was refused because it looked suspicious. Contact an administrator if it was you.',
    'suspicious_sign_in_block'      => 'Suspicious sign-in (:level): :reasons',
    'denied_sign_in_block'          => 'Sign-in reported as not the account owner.',
    'unknown_target'                => 'No account uses :target, and it is not an IP address.',

];
