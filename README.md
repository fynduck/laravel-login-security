# fynduck/laravel-login-security

Failed sign-in recording, brute-force detection and IP/account blocks for Laravel.

The package records every failed, throttled or blocked sign-in. It blocks an IP that keeps guessing, and it lets an admin block an IP or an account. It also records every successful sign-in, and flags one from a new device, IP address or country, or from too far away to have travelled since the last one. It sends no mail and revokes no session. When a block is set, it dispatches an `AccessBlocked` event, and your app decides what to do with it.

It is extra security, and it only provides the mechanics: recording, scoring, blocking and refusing, set in config, with an event for everything. It sends no email and has no views, routes or admin lists. Your app builds those on the events and the models, in its own style, and wires the package in at a few known places. Removing it means undoing exactly those (see "Removing it").

Requires PHP 8.2+ and Laravel 12 or 13 (Laravel 13 needs PHP 8.3+). Tested on PHP 8.2–8.5.

MIT licensed (see [LICENSE](LICENSE)).

## Contents

- [Add it to your project](#add-it-to-your-project)
- [Middleware](#middleware)
- [Standard Laravel sign-in](#standard-laravel-sign-in)
- [Your own sign-in (an API, JWT)](#your-own-sign-in-an-api-jwt)
- [Suspicious sign-ins](#suspicious-sign-ins), [Responses](#responses), ["This wasn't me"](#this-wasnt-me)
- [Turning it off](#turning-it-off)
- [Removing it](#removing-it)
- [Configuration](#configuration)
- [Detection rules](#detection-rules)
- [What the app can bind](#what-the-app-can-bind)
- [Events](#events)
- [Blocks](#blocks)
- [Models and pruning](#models-and-pruning)
- [Translations](#translations)
- [Tests](#tests)

## Add it to your project

1. **Require it.** Until the package is on Packagist, add its GitHub repository to your `composer.json`:

   ```json
   "repositories": [
       { "type": "vcs", "url": "https://github.com/fynduck/laravel-login-security" }
   ]
   ```

   ```bash
   composer require fynduck/laravel-login-security
   ```

   The service provider is auto-discovered.

2. **Publish the config and the migrations.**

   ```bash
   php artisan vendor:publish --tag=login-security-config
   php artisan vendor:publish --tag=login-security-migrations
   ```

   This publishes three migrations: `access_blocks`, `authentication_attempts` and `sign_ins`. In `config/login-security.php`, set `user_key_type` to the type of your `users.id`: `ulid` (the default), `uuid` or `id`. If your user model is not the `users` auth provider's model, also set `models.user`. Then run `php artisan migrate`.

3. **User model:** add the `HasAccessBlocks` trait. It gives `$user->isBlocked()` and the `activeAccessBlocks` relation, for admin lists to eager load.

   ```php
   use Fynduck\LoginSecurity\Models\Concerns\HasAccessBlocks;

   class User extends Authenticatable
   {
       use HasAccessBlocks;
   }
   ```

4. **Routes:** add `EnsureIpIsNotBlocked` to the sign-in routes, so a blocked IP is turned away. An IP block is enforced only where this middleware runs. See [Middleware](#middleware).

5. **Existing sessions of a blocked account** (recommended): the package refuses a blocked account's next sign-in, but someone who is already signed in stays signed in. Listen to `AccessBlocked` and end the account's sessions. With the database session driver:

   ```php
   use Fynduck\LoginSecurity\Enums\AccessBlockType;
   use Fynduck\LoginSecurity\Events\AccessBlocked;

   Event::listen(AccessBlocked::class, function (AccessBlocked $event): void {
       if ($event->accessBlock->type === AccessBlockType::User) {
           DB::table('sessions')->where('user_id', $event->accessBlock->user_id)->delete();
       }
   });
   ```

6. **Trusted proxies:** IP blocks rely on `$request->ip()`. Behind a load balancer or a gateway, configure `trustProxies` in `bootstrap/app.php`. Otherwise every request appears to come from the proxy, and one attacker gets everyone blocked. Also put the proxy's address in `SECURITY_NEVER_BLOCK_IPS`.

7. **Geolocation** (recommended): download a city database so sign-ins get a country and coordinates. See [Suspicious sign-ins](#suspicious-sign-ins).

8. **Optional:**
   - bind your own `SignInHistory` if you keep one (see [What the app can bind](#what-the-app-can-bind));
   - listen to `AccessBlocked` to mail your admins about automatic blocks;
   - extend the models (enum casts, factories, relations) and set them in `login-security.models`;
   - schedule pruning (see [Models and pruning](#models-and-pruning)).

Then follow [Standard Laravel sign-in](#standard-laravel-sign-in) or [Your own sign-in](#your-own-sign-in-an-api-jwt), depending on how your app signs users in.

## Middleware

The package has two middleware. Use the classes directly on routes or groups; you don't register anything.

| Middleware | Does |
|---|---|
| `Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked` | Turns a blocked IP away with `Exceptions\IpBlocked`, an HTTP 403 (see below). |
| `Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication` | Records a failed sign-in from the route's response, for a sign-in that does not use a guard (see [Your own sign-in](#your-own-sign-in-an-api-jwt)). |

```php
use Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked;
use Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication;

Route::post('/login', [AuthenticatedSessionController::class, 'store'])
    ->middleware([EnsureIpIsNotBlocked::class, 'throttle:login']);
```

A blocked IP gets `Exceptions\IpBlocked`, answered the way the request expects:

| Request | Answer |
|---|---|
| API call (`$request->expectsJson()`) | 403 `{"message": "…", "code": "ip_blocked"}` |
| Form submission (Blade, Breeze, an Inertia form) | back to the form with the message on `email`, as a validation error |
| Page view (GET) | your app's 403 error page: `resources/views/errors/403.blade.php`, or what your exception handler renders |

With **Breeze and Inertia**, put it on both the form page and its submission, so a blocked visitor sees why:

```php
Route::get('login', [AuthenticatedSessionController::class, 'create'])
    ->middleware(EnsureIpIsNotBlocked::class)
    ->name('login');

Route::post('login', [AuthenticatedSessionController::class, 'store'])
    ->middleware(EnsureIpIsNotBlocked::class);
```

An Inertia app shows its own error page for the GET through its exception handler. See Inertia's "Error handling" docs; `IpBlocked` is an `HttpException` with status 403:

```php
->withExceptions(function (Exceptions $exceptions): void {
    $exceptions->respond(function (Response $response, Throwable $exception, Request $request) {
        if ($exception instanceof IpBlocked && ! $request->expectsJson()) {
            return Inertia::render('Error', ['status' => 403, 'message' => $exception->getMessage()])
                ->toResponse($request)
                ->setStatusCode(403);
        }

        return $response;
    });
})
```

To turn blocked IPs away from the whole site, add it to a group in `bootstrap/app.php`:

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->web(append: EnsureIpIsNotBlocked::class);
})
```

**Order.** The order matters, and the package sets it for you. It adds both classes to Laravel's middleware priority list, ahead of `throttle`, so they always run in this order:

1. `RecordFailedAuthentication`: it wraps the other two, so it sees their 403 and 429 answers and records them;
2. `EnsureIpIsNotBlocked`: a blocked IP is refused before it spends any rate-limit budget;
3. `throttle`.

This holds whatever order a route lists them in. Without it, Laravel would move `throttle` (which is on its priority list) in front of them. You don't need any `prependToPriorityList` in your app.

## Standard Laravel sign-in

With session sign-in (Breeze, Jetstream, Fortify, or your own `Auth::attempt()`), steps 1–5 above are all you need. The guard fires Laravel's auth events, and the package listens to them:

| Laravel fires | The package |
|---|---|
| `Illuminate\Auth\Events\Failed`: wrong password in `Auth::attempt()` | records a failed `login`, reason `invalid_credentials`; the detection rules may block the IP |
| `Illuminate\Auth\Events\Lockout`: the login rate limiter | records a throttled `login`, reason `too_many_requests` |
| `Illuminate\Auth\Events\Validated`: password matched, before the user is logged in | refuses a blocked account (see below) |
| `Illuminate\Auth\Events\Login` | ends the account's alert (see [Detection rules](#detection-rules)) |

**A blocked account** gets `Fynduck\LoginSecurity\Exceptions\AccountBlocked` on `Validated`. A JSON request receives 403 `{"code": "account_blocked"}`; a form sign-in goes back with the message on `email`. The user is never logged in. Because `Validated` fires only after the password matched, a wrong password never reveals that the account is blocked.

Two things to check in your app:

- **A sign-in that logs the user in directly** (`Auth::login($user)` after registration, social login, or a custom Fortify `authenticateUsing` callback) does not fire `Validated`, so a block is not checked there. Fire it yourself before logging in: `event(new Validated('web', $user));`.
- **`Lockout` is recorded only if your rate limiter fires it.** The starter kits do; a hand-written limiter must call `event(new Lockout($request))`.

`Failed` is recorded only when the credentials contain an `email` key; otherwise the attempt is recorded without an address.

## Your own sign-in (an API, JWT)

If the sign-in does not go through a guard, the auth events are not fired for you. Instead:

1. **Record from the response.** Put `RecordFailedAuthentication` on each sign-in route, with the attempt type as the first parameter:

   ```php
   Route::post('/login', LoginController::class)
       ->middleware([RecordFailedAuthentication::class . ':login', EnsureIpIsNotBlocked::class, 'throttle:login']);

   Route::post('/refresh', RefreshController::class)
       ->middleware(RecordFailedAuthentication::class . ':refresh,refresh_token_invalid');
   ```

   - **First parameter: the attempt type**, a string of your choosing that is stored on the attempt. Use `login` for the password step: the per-account rules count only that type.
   - **Second parameter (optional): the reason** recorded for a 401 whose JSON body has no `code`. The default is `invalid_credentials`.

   What it records:
   - a 401, as failed, with the body's `code`, or else the route's reason;
   - a 429, as throttled, reason `too_many_requests`;
   - a 403 whose `code` is `ip_blocked` or `account_blocked`, as blocked.

   Any other response is not recorded, and a failure to record never changes the response. No password, code or token is ever stored.

2. **Set `record_auth_events` to `false`,** so a guard that is also in play does not record the same attempt twice.

3. **Refuse blocked accounts and end alerts.** Either fire the events as a guard would (`event(new Validated('api', $user))` before you issue anything, and `event(new Login('api', $user, false))` after a fresh sign-in), or call `$user->isBlocked()` and `AccountAlert::clear($userId)` yourself.

4. **Record successful sign-ins** yourself: call `SignInRecorder::record($user, $request)` after a fresh sign-in (not on a token refresh), and set `record_sign_ins` to `false`.

5. **Bind `AttemptSubjectResolver`** if a flow identifies the account by something other than an `email` field, such as a two-factor challenge token or a refresh token (see [What the app can bind](#what-the-app-can-bind)).

6. **List types that are not guesses** in `ignored_types`: for example `refresh`, if signed-out clients routinely send expired refresh tokens.

## Suspicious sign-ins

Every successful sign-in is stored in `sign_ins`, with:
- the IP address and User-Agent;
- the device ("Chrome on Windows");
- the country, city and coordinates, when a geolocation database is configured;
- how suspicious it was.

It is then compared with the account's earlier sign-ins. Sign-ins the owner denied don't count as earlier ones.

| Check | Flags | Default score |
|---|---|---|
| `NewDevice` | a browser and platform the account never used | 25 |
| `NewIpAddress` | an IP address it never signed in from | 10 |
| `NewCountry` | a country it never signed in from | 30 |
| `ImpossibleTravel` | the previous located sign-in is at least `min_distance_km` away, reached faster than `max_speed_kmh` | 40 |

The scores of the checks that flag a sign-in add up, capped at 100. The total gives the risk level: `low` below 25, `medium` from 25 and `high` from 70 (`login-security.risk_levels`). So a new device or a new country alone is `medium`, and a new IP alone is `low`. An account's first sign-in is never flagged.

From `medium` up, the package dispatches `Events\SuspiciousSignInDetected`; `$event->signIn->reasons` lists each check, reason and score. Listen to it to email the user or alert an admin. It is dispatched in the sign-in request, so queue slow listeners.

**Recording.** A sign-in through a guard is recorded from Laravel's `Login` event (`record_sign_ins`, on by default). Sessions restored from the "remember me" cookie are skipped. An app with its own sign-in calls `SignInRecorder::record($user, $request)` (see [Your own sign-in](#your-own-sign-in-an-api-jwt)).

### Responses

What happens to a suspicious sign-in is set in `login-security.suspicious_sign_in_responses`. Each response takes the lowest risk level that gets it (`'medium'` or `'high'`), or `null` for off. All are off by default, so out of the box a suspicious sign-in is only scored and announced.

| Key | Response |
|---|---|
| `refuse_from` | The sign-in is refused: the user is not logged in. A JSON request gets 403 `{"code": "sign_in_refused"}`; a form goes back with the message on `email` (`Exceptions\SignInRefused`). |
| `block_ip_from` | The IP gets an automatic block for `ip_block_duration_minutes` (not an allowlisted IP). |
| `block_account_from` | The account gets an automatic block until an admin lifts it. Careful: a real owner on a trip gets locked out. |

Setting a block also refuses this sign-in, so a user who is blocked now doesn't get in this one time. A refused sign-in is stored with `refused_at`, and its device, IP and country never count as known afterwards.

**Events:**
- `SuspiciousSignInDetected` is dispatched first, from `medium` up.
- `AccessBlocked` follows for each block.
- `SuspiciousSignInRefused` is dispatched just before the refusal.

Sending an email, alerting admins or signing other sessions out is your listeners' job.

### "This wasn't me"

`Actions\DenySignIn::deny($signIn)` records that the owner did not sign in:
- it sets `denied_at`, so that device, IP and country are never treated as known;
- it blocks the IP and/or the account if `denied_sign_in_responses` says so;
- it dispatches `SignInDenied`.

Calling it twice changes nothing.

How the owner says it is your app's: a signed link in your own email, or a button on an account page. For example:

```php
// Your listener: your notification, your template.
Event::listen(SuspiciousSignInDetected::class, function (SuspiciousSignInDetected $event): void {
    $denyUrl = URL::temporarySignedRoute('sign-ins.deny', now()->addDays(7), ['signIn' => $event->signIn]);

    $event->signIn->user->notify(new NewSignInNotification($event->signIn, $denyUrl));
});

// Your route.
Route::get('/sign-ins/{signIn}/deny', function (SignIn $signIn, DenySignIn $denySignIn) {
    $denySignIn->deny($signIn);

    return redirect('/account/security')->with('status', 'We signed that device out. Please change your password.');
})->middleware('signed')->name('sign-ins.deny');

// Your reaction.
Event::listen(SignInDenied::class, fn (SignInDenied $event) => /* sign the account out everywhere */ null);
```

If you show a location from DB-IP in an email or page, add its credit there (see [Geolocation](#geolocation)).

**Your own check:** implement `Fynduck\LoginSecurity\Contracts\SignInCheck`, whose `evaluate(SignIn $signIn)` returns a reason or `null`, and add it to `login-security.sign_in_checks` with its score. `SignIn::query()->earlierThan($signIn)` gives the account's earlier, non-denied sign-ins.

### Geolocation

Locations come from a local city database in MaxMind's `.mmdb` format, so no IP address leaves your server. Without one, no location is known, and `NewCountry` and `ImpossibleTravel` pass. Private and reserved addresses are never looked up.

- **DB-IP "IP to City Lite"** (free, no account, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)): download it monthly from https://db-ip.com/db/download/ip-to-city-lite, for example:

  ```bash
  curl -sSL "https://download.db-ip.com/free/dbip-city-lite-$(date +%Y-%m).mmdb.gz" | gunzip > storage/app/private/dbip-city-lite.mmdb
  ```

  Its license requires visible credit wherever you show the location, for example in an email: `IP Geolocation by <a href="https://db-ip.com">DB-IP</a>`.
- **MaxMind GeoLite2 City or GeoIP2 City** work the same way (account and license key, `geoipupdate`).

Point `SECURITY_GEOLOCATION_DATABASE` at the file. The file is opened on the first lookup of a process. Bind your own `Contracts\GeoLocator` for another source.

Accuracy is about the city at best, so `ImpossibleTravel` ignores distances under `min_distance_km` (300 by default).

## Turning it off

`SECURITY_ENABLED=false` (`login-security.enabled`) keeps the package installed but inactive:

- nothing is recorded, failed or successful;
- `EnsureIpIsNotBlocked` lets every IP through;
- nothing is blocked automatically;
- a blocked account is not refused;
- no alert is raised or ended.

Blocks and attempts already stored stay in the database, so turning it back on restores everything. Your integration code stays as it is. If your admin pages should disappear while it is off, check `config('login-security.enabled')` in their policies.

## Removing it

Undo each step of "Add it to your project", then remove the package:

1. Delete the `HasAccessBlocks` trait from the user model, and every `isBlocked()` / `activeAccessBlocks` use.
2. Delete `EnsureIpIsNotBlocked` and `RecordFailedAuthentication` from your routes and middleware groups.
3. Delete your `AccessBlocked` listeners, your `SignInHistory` / `AttemptSubjectResolver` bindings, your model subclasses, and anything else that imports `Fynduck\LoginSecurity\…`. Anything you missed fails loudly as a missing class. To find them: `grep -rn "LoginSecurity" app routes bootstrap config database tests`.
4. Run `composer remove fynduck/laravel-login-security`, then delete `config/login-security.php` and `lang/vendor/login-security` (if you published it).
5. The `access_blocks` and `authentication_attempts` tables can stay, or be dropped by a new migration. The published migrations do not reference package classes, so `migrate:fresh` keeps working.

## Configuration

`config/login-security.php`, after `vendor:publish --tag=login-security-config`:

| Key | Env | Default | Meaning |
|---|---|---|---|
| `enabled` | `SECURITY_ENABLED` | `true` | Off: the package does nothing (see [Turning it off](#turning-it-off)). |
| `block_attempts` | `SECURITY_BLOCK_ATTEMPTS` | `10` | Failures from one IP that block it (`TooManyFailuresFromIp`). |
| `block_window_minutes` | `SECURITY_BLOCK_WINDOW_MINUTES` | `60` | The window those failures are counted in; also used by `NewIpGuessingPassword` and `AccountGuessedFromManyIps`. |
| `block_duration_minutes` | `SECURITY_BLOCK_DURATION_MINUTES` | `1440` | How long that block lasts. |
| `new_ip_block_attempts` | `SECURITY_NEW_IP_BLOCK_ATTEMPTS` | `5` | Wrong passwords for one account, from an IP it never signed in from, that block the IP. |
| `new_ip_block_duration_minutes` | `SECURITY_NEW_IP_BLOCK_DURATION_MINUTES` | `60` | How long that block, and the account's alert, last (also for `AccountGuessedFromManyIps`). |
| `account_alert_block_duration_minutes` | `SECURITY_ACCOUNT_ALERT_BLOCK_DURATION_MINUTES` | `180` | How long an IP the account never signed in from is blocked for one wrong password on an account on alert. |
| `account_alert_attempts` | `SECURITY_ACCOUNT_ALERT_ATTEMPTS` | `10` | Wrong passwords for one account from all IPs together, in `block_window_minutes`, after which the next one from an IP it never signed in from blocks that IP and puts the account on alert (`AccountGuessedFromManyIps`). |
| `never_block_ips` | `SECURITY_NEVER_BLOCK_IPS` | none | IPs and CIDR ranges, comma-separated, that are never blocked or turned away. |
| `retention_days` | `SECURITY_RETENTION_DAYS` | `90` | Attempts older than this are pruned. |
| `geolocation.database_path` | `SECURITY_GEOLOCATION_DATABASE` | none | The `.mmdb` city database (see [Geolocation](#geolocation)). |
| `sign_in_retention_days` | `SECURITY_SIGN_IN_RETENTION_DAYS` | `365` | Sign-ins older than this are pruned. |
| `record_sign_ins` | — | `true` | Record sign-ins from Laravel's `Login` event. |
| `sign_in_checks` | — | the four checks | Check class => score (see [Suspicious sign-ins](#suspicious-sign-ins)). |
| `risk_levels.medium`, `risk_levels.high` | — | `25`, `70` | The lowest score of each risk level. |
| `impossible_travel.max_speed_kmh`, `impossible_travel.min_distance_km` | — | `900`, `300` | When travel counts as impossible. |
| `suspicious_sign_in_responses.refuse_from`, `.block_ip_from`, `.block_account_from` | — | `null` (off) | The lowest risk level (`medium`, `high`) that gets each response (see [Responses](#responses)). |
| `suspicious_sign_in_responses.ip_block_duration_minutes` | — | `1440` | How long such an IP block lasts. |
| `denied_sign_in_responses.block_ip`, `.block_account` | — | `false` | What `DenySignIn` also blocks. |
| `denied_sign_in_responses.ip_block_duration_minutes` | — | `1440` | How long that IP block lasts. |
| `rules` | — | the four rules | Detection rules, in order (see [Detection rules](#detection-rules)). |
| `ignored_types` | — | `[]` | Attempt types that are recorded but never count as guesses. |
| `record_auth_events` | — | `true` | Record Laravel's `Failed` and `Lockout` events. |
| `models.access_block`, `models.authentication_attempt`, `models.sign_in` | — | the package's models | Your subclasses, if you extend them. |
| `models.user` | — | the `users` auth provider's model | The user model. |
| `user_key_type` | — | `ulid` | `ulid`, `uuid` or `id`: the user key columns of the published migrations. |
| `tables.access_blocks`, `tables.authentication_attempts`, `tables.sign_ins` | — | the same names | Table names. |

One key is not read by the package. It is there for your app:

| Key | Env | Default | For |
|---|---|---|---|
| `new_ip_login_attempts_per_minute` | `SECURITY_NEW_IP_LOGIN_ATTEMPTS_PER_MINUTE` | `3` | A tighter login rate limit for an IP the account never signed in from, if your rate limiter asks `SignInHistory`. |

## Detection rules

After each recorded failure, the detector asks the rules in `login-security.rules`, in order. The first rule an IP breaks blocks it, with `AccessBlockSource::Automatic` and an expiry.

The detector skips an attempt when:
- its IP is in `never_block_ips`;
- its IP is already blocked;
- the attempt itself was refused by a block;
- its type is in `ignored_types`.

| Rule | Blocks |
|---|---|
| `TooManyFailuresFromIp` | An IP with `block_attempts` failures of any type in `block_window_minutes`, for `block_duration_minutes`. |
| `AccountOnAlert` | Any IP the account never signed in from (`SignInHistory`), other than the one that raised the alert, after one wrong password for an account on alert, for `account_alert_block_duration_minutes`. An IP the owner signs in from is left to the other rules, so a typo there does not lock the owner out. |
| `NewIpGuessingPassword` | An IP the account never signed in from (`SignInHistory`), after `new_ip_block_attempts` wrong passwords in `block_window_minutes`, for `new_ip_block_duration_minutes`. It also puts the account on alert for as long. |
| `AccountGuessedFromManyIps` | An IP the account never signed in from, after one wrong password once the account has `account_alert_attempts` wrong passwords from all IPs together in `block_window_minutes`, for `new_ip_block_duration_minutes`. It also puts the account on alert for as long, so guesses spread over many IPs still run out. |

A wrong password is a failed attempt of type `login` with an email address.

**Alerts** live in your cache store (`AccountAlert`). They end when the alert expires, or when the account signs in (the `Login` event, or `AccountAlert::clear()`).

**Your own rule:** implement `Fynduck\LoginSecurity\Contracts\DetectionRule` and list it in `login-security.rules`. Its `evaluate()` returns an `AutomaticBlock` (a reason and a duration in minutes), or `null` to let the next rule decide. Rules are resolved from the container, so they can take constructor dependencies. You can also remove or reorder the default rules.

## What the app can bind

| Contract | Default | Bind your own when |
|---|---|---|
| `Fynduck\LoginSecurity\Contracts\SignInHistory` | `SignInsTable`: an IP is known to an account once it has a recorded, non-denied sign-in from it (`EveryIpIsNew` is still available, and treats every IP as new) | you keep your own sign-in history (auth-style apps whose sessions are refresh tokens, for example) |
| `Fynduck\LoginSecurity\Contracts\GeoLocator` | `MmdbGeoLocator` when `geolocation.database_path` names a file, else `NullGeoLocator` | your locations come from somewhere else |
| `Fynduck\LoginSecurity\Contracts\AttemptSubjectResolver` | `EmailFromRequest`: the request's `email` field, lowercased, and the user with that email | a flow identifies the account by something else (used by `RecordFailedAuthentication` and the `Lockout` listener) |

Bind them in a service provider:

```php
public array $bindings = [
    SignInHistory::class => MySignInHistory::class,
];
```

## Events

| Event | When |
|---|---|
| `Events\SuspiciousSignInDetected` | a sign-in scored `medium` or `high` (see [Suspicious sign-ins](#suspicious-sign-ins)) |
| `Events\SuspiciousSignInRefused` | a configured response refused it (see [Responses](#responses)) |
| `Events\SignInDenied` | the owner said it was not them (`DenySignIn`) |
| `Events\AccessBlocked` | any block, automatic or manual (below) |

`Fynduck\LoginSecurity\Events\AccessBlocked` is dispatched for every block, automatic or manual, inside the transaction that writes it. A listener that throws therefore rolls the block back. Typical listeners:

- end the account's sessions or tokens, when `$event->accessBlock->type` is `AccessBlockType::User`;
- mail the admins, when `$event->accessBlock->source` is `AccessBlockSource::Automatic`.

## Blocks

- **Set:** `Actions\BlockAccess::blockIpAddress($ip, $source, $reason, $blockedBy, $expiresAt)` and `blockUser($user, $reason, $blockedBy, $expiresAt)`. A block without `expiresAt` lasts until it is lifted.
- **Enforced:** an IP block by `EnsureIpIsNotBlocked`; an account block on `Validated`, or wherever you call `$user->isBlocked()`.
- **Lifted:** `$accessBlock->unblock($admin)`. Lifting closes the row rather than deleting it, so the table keeps the history of every block. `$accessBlock->status()` is `active`, `expired` or `unblocked`.
- **Locked out:** `php artisan security:unblock <ip|email>` lifts every active block on an IP or an account, for an admin who has blocked themselves.

## Models and pruning

The package's models are `Fynduck\LoginSecurity\Models\AccessBlock`, `AuthenticationAttempt` and `SignIn`. On `AuthenticationAttempt`, `type` and `reason` are plain strings. Extend the models to cast them to your own enums, or to add factories and relations. Then set your subclasses in `login-security.models`.

Attempts are pruned after `retention_days` and sign-ins after `sign_in_retention_days` (`MassPrunable`). `model:prune` only scans `app/Models`, so either extend the models there, or schedule them explicitly:

```php
Schedule::command('model:prune', ['--model' => [
    \Fynduck\LoginSecurity\Models\AuthenticationAttempt::class,
    \Fynduck\LoginSecurity\Models\SignIn::class,
]])->daily();
```

## Translations

The messages (`ip_blocked`, `account_blocked`, the automatic block reasons, the `security:unblock` output) are in `login-security::messages`. To change them:

```bash
php artisan vendor:publish --tag=login-security-lang
```

## Tests

```bash
composer install
composer test
```

The tests run with Orchestra Testbench on SQLite in memory. To also test a real geolocation database, set `LOGIN_SECURITY_TEST_MMDB` to its path. `composer lint` formats the code with Pint.
