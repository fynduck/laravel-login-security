<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Tests\Fixtures\Account;
use Fynduck\LoginSecurity\Tests\TestCase;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The published migrations follow login-security.user_key_type and the
 * table names in login-security.tables.
 */
class MigrationsTest extends TestCase
{
    /**
     * @return array<string, array{string, string}>
     */
    public static function userKeyTypes(): array
    {
        return [
            'ulid' => ['ulid', '01JD0000000000000000000000'],
            'uuid' => ['uuid', '9b2f3c1e-0000-4000-8000-000000000000'],
            'id'   => ['id', '42'],
        ];
    }

    #[DataProvider('userKeyTypes')]
    public function test_the_account_columns_take_the_configured_key_type(string $userKeyType, string $userId): void
    {
        config([
            'login-security.user_key_type'                  => $userKeyType,
            'login-security.tables.access_blocks'           => 'blocks',
            'login-security.tables.authentication_attempts' => 'attempts',
            'login-security.tables.sign_ins'                => 'sign_in_history',
        ]);

        Schema::create('accounts_' . $userKeyType, static function (Blueprint $table) use ($userKeyType): void {
            match ($userKeyType) {
                'ulid' => $table->ulid('id')->primary(),
                'uuid' => $table->uuid('id')->primary(),
                'id'   => $table->id(),
            };
        });
        DB::table('accounts_' . $userKeyType)->insert(['id' => $userId]);
        Account::$accountsTable = 'accounts_' . $userKeyType;
        config(['login-security.models.user' => Account::class]);

        foreach (glob(__DIR__ . '/../../database/migrations/*.php') as $file) {
            /** @var Migration $migration */
            $migration = require $file;
            $migration->up();
        }

        $this->assertTrue(Schema::hasColumns('blocks', ['user_id', 'blocked_by', 'unblocked_by']));
        $this->assertTrue(Schema::hasColumn('attempts', 'user_id'));
        $this->assertTrue(Schema::hasColumn('sign_in_history', 'user_id'));

        DB::table('blocks')->insert(['id' => '01JD0000000000000000000001', 'type' => 'user', 'user_id' => $userId, 'source' => 'manual']);
        $this->assertSame(1, DB::table('blocks')->where('user_id', $userId)->count());
    }
}
