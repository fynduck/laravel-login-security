# Changelog

## Unreleased

### Changed
- `AccountOnAlert` no longer blocks an IP the account has signed in from (`SignInHistory`). One typo by the owner at home, while the account was on alert, used to block that IP for `account_alert_block_duration_minutes`. Bind `EveryIpIsNew` for the old behaviour.

### Added
- A per-account budget across IPs: the new rule `AccountGuessedFromManyIps` blocks an IP the account never signed in from, and puts the account on alert, once the account has `account_alert_attempts` (`SECURITY_ACCOUNT_ALERT_ATTEMPTS`, default `10`) wrong passwords from all IPs together in `block_window_minutes`. Guesses spread over many IPs, each under `new_ip_block_attempts`, no longer go on unchecked.

### Upgrading
- If you published the config, add `account_alert_attempts` and append `AccountGuessedFromManyIps::class` to `rules`.

## v0.2.1

### Fixed
- `EnsureIpIsNotBlocked` answered every request with JSON, which a Breeze, Inertia or Blade app can't show. It now throws `Exceptions\IpBlocked` (an HTTP 403), answered the way the request expects:
  - an API call gets JSON 403 `ip_blocked`, as before;
  - a form submission goes back to the form with the message on `email`;
  - a page view gets the app's 403 error page.
- `RecordFailedAuthentication` records a blocked form submission as `blocked`, even when it is answered with a redirect.

## v0.2.0 (2026-11-30)

### Added
- Successful sign-ins are recorded in a new `sign_ins` table (migration `create_sign_ins_table`), with the device, country, city and coordinates.
- Four checks (`NewDevice`, `NewIpAddress`, `NewCountry`, `ImpossibleTravel`) score each sign-in against the account's earlier ones, giving a risk level (`low`, `medium`, `high`).
- `SuspiciousSignInDetected` is dispatched from `medium` up.
- Geolocation from a local `.mmdb` city database (DB-IP City Lite, MaxMind GeoLite2/GeoIP2), set with `SECURITY_GEOLOCATION_DATABASE`.
- `SignInRecorder::record()` for apps with their own sign-in, and a listener on Laravel's `Login` event (`record_sign_ins`).
- Pint (`composer lint`), also run in CI.
- Responses to a suspicious sign-in in `suspicious_sign_in_responses`, all off by default: refuse it (`Exceptions\SignInRefused`, 403 `sign_in_refused`), block the IP, or block the account, each from a risk level. Setting a block also refuses the sign-in. Refused sign-ins get `refused_at`.
- `Actions\DenySignIn` for "this wasn't me", with `denied_sign_in_responses` (block the IP and/or the account).
- Events `SuspiciousSignInRefused` and `SignInDenied`.
- `BlockAccess::blockUser()` takes an optional `$source` (default `Manual`).

- Support for PHP 8.2 and Laravel 12, besides PHP 8.3+ and Laravel 13. CI tests PHP 8.2–8.5 against Laravel 12 and 13. Laravel 11 is not supported: every Laravel 11 release has open security advisories, so Composer refuses to install it.

### Removed
- `SuspiciousActivityReport`, and the `suspicious_attempts` / `suspicious_window_minutes` config keys. The package has no admin lists; build your report as queries on `AuthenticationAttempt` and `AccessBlock` in your app.

### Changed
- The default `SignInHistory` is now `SignInsTable`, the recorded sign-ins. It used to be `EveryIpIsNew`, which treats every IP as new; bind that if you prefer the old behaviour.

### Upgrading
- Publish and run the new migration: `php artisan vendor:publish --tag=login-security-migrations`, then `php artisan migrate`.
- Republish or merge the new config keys.

## v0.1.0 (2026-11-30)

The first release: failed sign-in recording, brute-force detection with three rules, and IP and account blocks.
