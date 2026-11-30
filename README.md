# fynduck/laravel-login-security

Failed sign-in recording, brute-force detection and IP/account blocks for Laravel.

The package records every failed, throttled or blocked sign-in. It blocks an IP that keeps guessing, and it lets an admin block an IP or an account. It sends no mail and revokes no session. When a block is set, it dispatches an `AccessBlocked` event, and your app decides what to do with it.

It is extra security. Your app wires it in at a few known places, and removing it means undoing exactly those (see "Removing it").

Requires PHP 8.3+ and Laravel 13.

MIT licensed (see [LICENSE](LICENSE)).

## Contents

- [Add it to your project](#add-it-to-your-project)
- [Middleware](#middleware)
- [Standard Laravel sign-in](#standard-laravel-sign-in)
- [Your own sign-in (an API, JWT)](#your-own-sign-in-an-api-jwt)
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

   In `config/login-security.php`, set `user_key_type` to the type of your `users.id`: `ulid` (the default), `uuid` or `id`. If your user model is not the `users` auth provider's model, also set `models.user`. Then run `php artisan migrate`.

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

7. **Optional:**
   - bind your own `SignInHistory` if you keep one (see [What the app can bind](#what-the-app-can-bind));
   - listen to `AccessBlocked` to mail your admins about automatic blocks;
   - extend the models (enum casts, factories, relations) and set them in `login-security.models`;
   - schedule pruning (see [Models and pruning](#models-and-pruning)).

Then follow [Standard Laravel sign-in](#standard-laravel-sign-in) or [Your own sign-in](#your-own-sign-in-an-api-jwt), depending on how your app signs users in.

## Middleware

The package has two middleware. Use the classes directly on routes or groups; you don't register anything.

| Middleware | Does |
|---|---|
| `Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked` | Answers a blocked IP with 403 `{"code": "ip_blocked"}`. |
| `Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication` | Records a failed sign-in from the route's response, for a sign-in that does not use a guard (see [Your own sign-in](#your-own-sign-in-an-api-jwt)). |

```php
use Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked;
use Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication;

Route::post('/login', [AuthenticatedSessionController::class, 'store'])
    ->middleware([EnsureIpIsNotBlocked::class, 'throttle:login']);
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

4. **Bind `AttemptSubjectResolver`** if a flow identifies the account by something other than an `email` field, such as a two-factor challenge token or a refresh token (see [What the app can bind](#what-the-app-can-bind)).

5. **List types that are not guesses** in `ignored_types`: for example `refresh`, if signed-out clients routinely send expired refresh tokens.

## Turning it off

`SECURITY_ENABLED=false` (`login-security.enabled`) keeps the package installed but inactive:

- nothing is recorded;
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
| `block_window_minutes` | `SECURITY_BLOCK_WINDOW_MINUTES` | `60` | The window those failures are counted in; also used by `NewIpGuessingPassword`. |
| `block_duration_minutes` | `SECURITY_BLOCK_DURATION_MINUTES` | `1440` | How long that block lasts. |
| `new_ip_block_attempts` | `SECURITY_NEW_IP_BLOCK_ATTEMPTS` | `5` | Wrong passwords for one account, from an IP it never signed in from, that block the IP. |
| `new_ip_block_duration_minutes` | `SECURITY_NEW_IP_BLOCK_DURATION_MINUTES` | `60` | How long that block, and the account's alert, last. |
| `account_alert_block_duration_minutes` | `SECURITY_ACCOUNT_ALERT_BLOCK_DURATION_MINUTES` | `180` | How long an IP is blocked for one wrong password on an account on alert. |
| `never_block_ips` | `SECURITY_NEVER_BLOCK_IPS` | none | IPs and CIDR ranges, comma-separated, that are never blocked or turned away. |
| `retention_days` | `SECURITY_RETENTION_DAYS` | `90` | Attempts older than this are pruned. |
| `rules` | — | the three rules | Detection rules, in order (see [Detection rules](#detection-rules)). |
| `ignored_types` | — | `[]` | Attempt types that are recorded but never count as guesses. |
| `record_auth_events` | — | `true` | Record Laravel's `Failed` and `Lockout` events. |
| `models.access_block`, `models.authentication_attempt` | — | the package's models | Your subclasses, if you extend them. |
| `models.user` | — | the `users` auth provider's model | The user model. |
| `user_key_type` | — | `ulid` | `ulid`, `uuid` or `id`: the user key columns of the published migrations. |
| `tables.access_blocks`, `tables.authentication_attempts` | — | the same names | Table names. |

Three keys are not read by the package. They are there for your app:

| Key | Env | Default | For |
|---|---|---|---|
| `suspicious_attempts` | `SECURITY_SUSPICIOUS_ATTEMPTS` | `3` | The threshold to pass to `SuspiciousActivityReport` on an admin page. |
| `suspicious_window_minutes` | `SECURITY_SUSPICIOUS_WINDOW_MINUTES` | `15` | Its time window. |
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
| `AccountOnAlert` | Any IP other than the one that raised the alert, after one wrong password for an account on alert, for `account_alert_block_duration_minutes`. |
| `NewIpGuessingPassword` | An IP the account never signed in from (`SignInHistory`), after `new_ip_block_attempts` wrong passwords in `block_window_minutes`, for `new_ip_block_duration_minutes`. It also puts the account on alert for as long. |

A wrong password is a failed attempt of type `login` with an email address.

**Alerts** live in your cache store (`AccountAlert`). They end when the alert expires, or when the account signs in (the `Login` event, or `AccountAlert::clear()`).

**Your own rule:** implement `Fynduck\LoginSecurity\Contracts\DetectionRule` and list it in `login-security.rules`. Its `evaluate()` returns an `AutomaticBlock` (a reason and a duration in minutes), or `null` to let the next rule decide. Rules are resolved from the container, so they can take constructor dependencies. You can also remove or reorder the default rules.

## What the app can bind

| Contract | Default | Bind your own when |
|---|---|---|
| `Fynduck\LoginSecurity\Contracts\SignInHistory` | `EveryIpIsNew`: no history, so every IP counts as new and the strict new-IP rule always applies | you keep a sign-in history and want known IPs held to the looser limits |
| `Fynduck\LoginSecurity\Contracts\AttemptSubjectResolver` | `EmailFromRequest`: the request's `email` field, lowercased, and the user with that email | a flow identifies the account by something else (used by `RecordFailedAuthentication` and the `Lockout` listener) |

Bind them in a service provider:

```php
public array $bindings = [
    SignInHistory::class => MySignInHistory::class,
];
```

## Events

`Fynduck\LoginSecurity\Events\AccessBlocked` is dispatched for every block, automatic or manual, inside the transaction that writes it. A listener that throws therefore rolls the block back. Typical listeners:

- end the account's sessions or tokens, when `$event->accessBlock->type` is `AccessBlockType::User`;
- mail the admins, when `$event->accessBlock->source` is `AccessBlockSource::Automatic`.

## Blocks

- **Set:** `Actions\BlockAccess::blockIpAddress($ip, $source, $reason, $blockedBy, $expiresAt)` and `blockUser($user, $reason, $blockedBy, $expiresAt)`. A block without `expiresAt` lasts until it is lifted.
- **Enforced:** an IP block by `EnsureIpIsNotBlocked`; an account block on `Validated`, or wherever you call `$user->isBlocked()`.
- **Lifted:** `$accessBlock->unblock($admin)`. Lifting closes the row rather than deleting it, so the table keeps the history of every block. `$accessBlock->status()` is `active`, `expired` or `unblocked`.
- **Locked out:** `php artisan security:unblock <ip|email>` lifts every active block on an IP or an account, for an admin who has blocked themselves.
- **Report:** `SuspiciousActivityReport::byIpAddress($since, $threshold)` and `byEmail($since, $threshold)` list the IPs and addresses with many failures, each marked `blocked` or `suspicious`, for an admin page.

## Models and pruning

The package's models are `Fynduck\LoginSecurity\Models\AccessBlock` and `AuthenticationAttempt`. On `AuthenticationAttempt`, `type` and `reason` are plain strings. Extend the models to cast them to your own enums, or to add factories and relations. Then set your subclasses in `login-security.models`.

Attempts are pruned after `retention_days` (`MassPrunable`). `model:prune` only scans `app/Models`, so either extend `AuthenticationAttempt` there, or schedule it explicitly:

```php
Schedule::command('model:prune', ['--model' => [\Fynduck\LoginSecurity\Models\AuthenticationAttempt::class]])->daily();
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

The tests run with Orchestra Testbench on SQLite in memory.
