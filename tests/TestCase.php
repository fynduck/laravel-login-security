<?php

namespace Fynduck\LoginSecurity\Tests;

use Fynduck\LoginSecurity\LoginSecurityServiceProvider;
use Fynduck\LoginSecurity\Tests\Fixtures\User;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase as Orchestra;

/**
 * A bare Laravel app with the package, a ULID users table and the package's
 * own migrations — what an app gets after publishing them.
 */
abstract class TestCase extends Orchestra
{
    use RefreshDatabase;

    protected const string ATTACKER_IP = '203.0.113.9';

    protected function getPackageProviders($app): array
    {
        return [LoginSecurityServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('auth.providers.users.model', User::class);
        $app['config']->set('login-security.never_block_ips', []);
    }

    protected function defineDatabaseMigrations(): void
    {
        Schema::create('users', static function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password');
            $table->rememberToken();
            $table->timestamps();
        });

        $this->loadMigrationsFrom(__DIR__ . '/../database/migrations');
    }

    protected function createUser(string $email = 'victim@example.com', string $password = 'password'): User
    {
        return User::query()->create(['name' => 'Victim', 'email' => $email, 'password' => Hash::make($password)]);
    }

    protected function fromIp(string $ipAddress): static
    {
        return $this->withServerVariables(['REMOTE_ADDR' => $ipAddress]);
    }
}
