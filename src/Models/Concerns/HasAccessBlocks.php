<?php

namespace Fynduck\LoginSecurity\Models\Concerns;

use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Fynduck\LoginSecurity\LoginSecurity;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * The account blocks of the app's user model. The app refuses a blocked
 * account wherever it signs users in, by asking isBlocked().
 */
trait HasAccessBlocks
{
    /**
     * Account blocks in force; the closed ones stay in access_blocks as
     * history.
     */
    public function activeAccessBlocks(): HasMany
    {
        return $this->hasMany(LoginSecurity::accessBlockModel(), 'user_id')->where('type', AccessBlockType::User)->active();
    }

    /**
     * Blocked from signing in. Loads the relation when needed — lists eager
     * load it.
     */
    public function isBlocked(): bool
    {
        return $this->loadMissing('activeAccessBlocks')->activeAccessBlocks->isNotEmpty();
    }
}
