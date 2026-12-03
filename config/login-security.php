<?php

use Fynduck\LoginSecurity\Models\AccessBlock;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Fynduck\LoginSecurity\Models\SignIn;
use Fynduck\LoginSecurity\Rules\AccountGuessedFromManyIps;
use Fynduck\LoginSecurity\Rules\AccountOnAlert;
use Fynduck\LoginSecurity\Rules\NewIpGuessingPassword;
use Fynduck\LoginSecurity\Rules\TooManyFailuresFromIp;
use Fynduck\LoginSecurity\SignInChecks\ImpossibleTravel;
use Fynduck\LoginSecurity\SignInChecks\NewCountry;
use Fynduck\LoginSecurity\SignInChecks\NewDevice;
use Fynduck\LoginSecurity\SignInChecks\NewIpAddress;

return [

    /*
    |--------------------------------------------------------------------------
    | Failed sign-ins
    |--------------------------------------------------------------------------
    |
    | Every failed, throttled or blocked sign-in is kept in
    | authentication_attempts. An IP with `block_attempts` inside
    | `block_window_minutes` is blocked automatically for
    | `block_duration_minutes`. Lists and reports for an admin page are the
    | app's own queries on the models.
    |
    | An IP an account never signed in from (Contracts\SignInHistory) is held
    | tighter for that account: `new_ip_login_attempts_per_minute` (for the
    | app's own rate limiter), and `new_ip_block_attempts` wrong passwords
    | inside `block_window_minutes` block it for
    | `new_ip_block_duration_minutes` and put the account on alert for as
    | long: one wrong password from any other IP the account never signed in
    | from then blocks that IP for `account_alert_block_duration_minutes`.
    |
    | The account also has a budget across IPs: once it has
    | `account_alert_attempts` wrong passwords from all IPs together inside
    | `block_window_minutes`, the next one from an IP it never signed in
    | from blocks that IP and puts the account on alert the same way. An IP
    | the account signs in from is never blocked by an alert.
    |
    */

    // Off: nothing is recorded, no IP is turned away or blocked, a blocked
    // account is not refused and no alert is raised — as if the package were
    // not installed. The stored history stays readable.
    'enabled' => (bool) env('SECURITY_ENABLED', true),

    'block_attempts'         => (int) env('SECURITY_BLOCK_ATTEMPTS', 10),
    'block_window_minutes'   => (int) env('SECURITY_BLOCK_WINDOW_MINUTES', 60),
    'block_duration_minutes' => (int) env('SECURITY_BLOCK_DURATION_MINUTES', 60 * 24),

    'new_ip_login_attempts_per_minute'     => (int) env('SECURITY_NEW_IP_LOGIN_ATTEMPTS_PER_MINUTE', 3),
    'new_ip_block_attempts'                => (int) env('SECURITY_NEW_IP_BLOCK_ATTEMPTS', 5),
    'new_ip_block_duration_minutes'        => (int) env('SECURITY_NEW_IP_BLOCK_DURATION_MINUTES', 60),
    'account_alert_block_duration_minutes' => (int) env('SECURITY_ACCOUNT_ALERT_BLOCK_DURATION_MINUTES', 60 * 3),
    'account_alert_attempts'               => (int) env('SECURITY_ACCOUNT_ALERT_ATTEMPTS', 10),

    // BruteForceDetector's rules, in order: the first one an IP breaks
    // blocks it (Contracts\DetectionRule).
    'rules' => [
        TooManyFailuresFromIp::class,
        AccountOnAlert::class,
        NewIpGuessingPassword::class,
        AccountGuessedFromManyIps::class,
    ],

    // Record Laravel's own auth events: Illuminate\Auth\Events\Failed (a
    // wrong password through a guard, type `login`) and Lockout (the login
    // rate limiter, a 429). An app whose sign-in does not go through a
    // guard uses the RecordFailedAuthentication middleware instead.
    'record_auth_events' => true,

    // Attempt types that are recorded but never count as guesses: neither
    // the detector nor the suspicious-activity report looks at them.
    'ignored_types' => [],

    // Attempts older than this are deleted by `model:prune` (daily).
    'retention_days' => (int) env('SECURITY_RETENTION_DAYS', 90),

    /*
    |--------------------------------------------------------------------------
    | Successful sign-ins
    |--------------------------------------------------------------------------
    |
    | Every successful sign-in is kept in sign_ins with its device and
    | location, and compared with the account's earlier ones. Each check in
    | `sign_in_checks` that flags it adds its score (capped at 100); the
    | total gives the risk level, and from `medium` up the package
    | dispatches SuspiciousSignInDetected. An account's first sign-in is
    | never flagged.
    |
    */

    // Record sign-ins from Laravel's Login event (SessionGuard). An app
    // with its own sign-in calls SignInRecorder::record() instead.
    'record_sign_ins' => true,

    // Check => score.
    'sign_in_checks' => [
        NewDevice::class        => 25,
        NewIpAddress::class     => 10,
        NewCountry::class       => 30,
        ImpossibleTravel::class => 40,
    ],

    // The lowest score of each level; below `medium` is `low`.
    'risk_levels' => [
        'medium' => 25,
        'high'   => 70,
    ],

    // Faster than `max_speed_kmh` since the previous sign-in, over at least
    // `min_distance_km`: the minimum distance absorbs city-level
    // inaccuracy of free geolocation databases.
    // Automatic responses to a suspicious sign-in, all off by default: the
    // lowest risk level (`medium` or `high`) that gets each one, or null.
    // A refused sign-in does not log the user in (403 `sign_in_refused`,
    // or back to the form). Setting a block refuses the sign-in too. The
    // events (SuspiciousSignInDetected, SuspiciousSignInRefused,
    // AccessBlocked) fire either way; notifying anyone is the app's job.
    'suspicious_sign_in_responses' => [
        'refuse_from'               => null,
        'block_ip_from'             => null,
        'block_account_from'        => null,
        'ip_block_duration_minutes' => 60 * 24,
    ],

    // What DenySignIn ("this wasn't me", wired by the app) does besides
    // marking the sign-in denied and dispatching SignInDenied.
    'denied_sign_in_responses' => [
        'block_ip'                  => false,
        'block_account'             => false,
        'ip_block_duration_minutes' => 60 * 24,
    ],

    'impossible_travel' => [
        'max_speed_kmh'   => 900,
        'min_distance_km' => 300,
    ],

    // A local MaxMind-format (.mmdb) city database: DB-IP "IP to City Lite"
    // (free, CC BY 4.0, credit "IP Geolocation by DB-IP") or MaxMind
    // GeoLite2/GeoIP2 City. No IP leaves the server. Without one, no
    // location is known and the country and travel checks pass.
    'geolocation' => [
        'database_path' => env('SECURITY_GEOLOCATION_DATABASE'),
    ],

    // Sign-ins older than this are deleted by `model:prune`.
    'sign_in_retention_days' => (int) env('SECURITY_SIGN_IN_RETENTION_DAYS', 365),

    // IPs and CIDR ranges that are never blocked, automatically or by hand,
    // comma-separated: the admins' office, and above all the gateway — if
    // trusted proxies were ever misconfigured every request would appear to
    // come from it, and one attacker would lock everybody out.
    'never_block_ips' => array_values(array_filter(array_map(
        trim(...),
        explode(',', (string) env('SECURITY_NEVER_BLOCK_IPS', '')),
    ))),

    // The models, which the app may extend (casts, relations, factories).
    // `user` defaults to the model of the `users` auth provider.
    'models' => [
        'access_block'           => AccessBlock::class,
        'authentication_attempt' => AuthenticationAttempt::class,
        'sign_in'                => SignIn::class,
        'user'                   => null,
    ],

    // The type of the users table's key, for the account columns of the
    // published migrations: ulid, uuid or id.
    'user_key_type' => 'ulid',

    'tables' => [
        'access_blocks'           => 'access_blocks',
        'authentication_attempts' => 'authentication_attempts',
        'sign_ins'                => 'sign_ins',
    ],

];
