# Changelog

## Unreleased

### Added
- Successful sign-ins are recorded in a new `sign_ins` table (migration `create_sign_ins_table`), with the device, country, city and coordinates.
- Four checks (`NewDevice`, `NewIpAddress`, `NewCountry`, `ImpossibleTravel`) score each sign-in against the account's earlier ones, giving a risk level (`low`, `medium`, `high`).
- `SuspiciousSignInDetected` is dispatched from `medium` up.
- Geolocation from a local `.mmdb` city database (DB-IP City Lite, MaxMind GeoLite2/GeoIP2), set with `SECURITY_GEOLOCATION_DATABASE`.
- `SignInRecorder::record()` for apps with their own sign-in, and a listener on Laravel's `Login` event (`record_sign_ins`).
- Pint (`composer lint`), also run in CI.

- Support for PHP 8.2 and Laravel 12, besides PHP 8.3+ and Laravel 13. CI tests PHP 8.2–8.5 against Laravel 12 and 13. Laravel 11 is not supported: every Laravel 11 release has open security advisories, so Composer refuses to install it.

### Changed
- The default `SignInHistory` is now `SignInsTable`, the recorded sign-ins. It used to be `EveryIpIsNew`, which treats every IP as new; bind that if you prefer the old behaviour.

### Upgrading
- Publish and run the new migration: `php artisan vendor:publish --tag=login-security-migrations`, then `php artisan migrate`.
- Republish or merge the new config keys.

## v0.1.0 (2026-11-30)

The first release: failed sign-in recording, brute-force detection with three rules, and IP and account blocks.
