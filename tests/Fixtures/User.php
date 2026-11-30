<?php

namespace Fynduck\LoginSecurity\Tests\Fixtures;

use Fynduck\LoginSecurity\Models\Concerns\HasAccessBlocks;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Foundation\Auth\User as Authenticatable;

/**
 * The app's user model in the package tests.
 */
class User extends Authenticatable
{
    use HasAccessBlocks;
    use HasUlids;

    protected $fillable = [
        'name',
        'email',
        'password',
    ];
}
