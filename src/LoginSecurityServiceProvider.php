<?php

namespace Fynduck\LoginSecurity;

use Fynduck\LoginSecurity\Console\UnblockAccess;
use Fynduck\LoginSecurity\Contracts\AttemptSubjectResolver;
use Fynduck\LoginSecurity\Contracts\SignInHistory;
use Fynduck\LoginSecurity\Defaults\EmailFromRequest;
use Fynduck\LoginSecurity\Defaults\EveryIpIsNew;
use Fynduck\LoginSecurity\Http\Middleware\EnsureIpIsNotBlocked;
use Fynduck\LoginSecurity\Http\Middleware\RecordFailedAuthentication;
use Fynduck\LoginSecurity\Listeners\EndAccountAlert;
use Fynduck\LoginSecurity\Listeners\RecordFailedSignIn;
use Fynduck\LoginSecurity\Listeners\RecordLockout;
use Fynduck\LoginSecurity\Listeners\RefuseBlockedAccount;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Validated;
use Illuminate\Contracts\Http\Kernel as HttpKernelContract;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Illuminate\Routing\Middleware\ThrottleRequestsWithRedis;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;

class LoginSecurityServiceProvider extends ServiceProvider
{
    /**
     * Defaults the app may rebind: every IP is new (the tight rules apply),
     * and the subject of a request is its `email` field.
     */
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/login-security.php', 'login-security');

        $this->app->bindIf(SignInHistory::class, EveryIpIsNew::class);
        $this->app->bindIf(AttemptSubjectResolver::class, EmailFromRequest::class);
    }

    public function boot(): void
    {
        $this->loadTranslationsFrom(__DIR__ . '/../lang', 'login-security');

        $this->placeMiddlewareBeforeThrottle();

        Event::listen(Validated::class, RefuseBlockedAccount::class);
        Event::listen(Login::class, EndAccountAlert::class);

        if (config('login-security.record_auth_events')) {
            Event::listen(Failed::class, RecordFailedSignIn::class);
            Event::listen(Lockout::class, RecordLockout::class);
        }

        if ($this->app->runningInConsole()) {
            $this->publishes([__DIR__ . '/../config/login-security.php' => config_path('login-security.php')], 'login-security-config');
            $this->publishes([__DIR__ . '/../lang' => $this->app->langPath('vendor/login-security')], 'login-security-lang');
            $this->publishesMigrations([__DIR__ . '/../database/migrations' => database_path('migrations')], 'login-security-migrations');

            $this->commands([UnblockAccess::class]);
        }
    }

    /**
     * Laravel sorts a route's middleware by its priority list, and
     * `throttle` is on it, so without this it would run before the package's
     * middleware whatever order the route lists them in. The order is:
     * RecordFailedAuthentication (it must see the 403 and 429 answers of the
     * other two), then EnsureIpIsNotBlocked (a blocked IP spends no
     * rate-limit budget), then the throttle.
     */
    private function placeMiddlewareBeforeThrottle(): void
    {
        $kernel = $this->app->make(HttpKernelContract::class);

        if (! $kernel instanceof HttpKernel) {
            return;
        }

        $throttle = [ThrottleRequests::class, ThrottleRequestsWithRedis::class];

        $kernel->addToMiddlewarePriorityBefore($throttle, RecordFailedAuthentication::class);
        $kernel->addToMiddlewarePriorityBefore($throttle, EnsureIpIsNotBlocked::class);
    }
}
