<?php

namespace Fynduck\LoginSecurity\Tests\Fixtures;

use Illuminate\Database\Eloquent\Model;

/**
 * A user model on a table the test picks, for the migrations test.
 */
class Account extends Model
{
    public static string $accountsTable = 'accounts';

    public function getTable(): string
    {
        return static::$accountsTable;
    }
}
