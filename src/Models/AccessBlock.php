<?php

namespace Fynduck\LoginSecurity\Models;

use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\Concerns\AccessBlockHelpers;
use Fynduck\LoginSecurity\Models\Concerns\AccessBlockScopes;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * A block on an IP address (EnsureIpIsNotBlocked turns its requests away)
 * or on an account (HasAccessBlocks::isBlocked()). Automatic blocks come
 * from BruteForceDetector and expire; manual ones are set by an admin and
 * may last until lifted.
 *
 * Unblocking closes the row instead of deleting it, so the table is also
 * the history of every block.
 */
class AccessBlock extends Model
{
    use AccessBlockHelpers;
    use AccessBlockScopes;
    use HasUlids;

    protected $fillable = [
        'type',
        'ip_address',
        'user_id',
        'source',
        'reason',
        'blocked_by',
        'expires_at',
        'unblocked_at',
        'unblocked_by',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'type'         => AccessBlockType::class,
            'source'       => AccessBlockSource::class,
            'expires_at'   => 'datetime',
            'unblocked_at' => 'datetime',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(LoginSecurity::userModel(), 'user_id');
    }

    public function blockedBy(): BelongsTo
    {
        return $this->belongsTo(LoginSecurity::userModel(), 'blocked_by');
    }

    public function unblockedBy(): BelongsTo
    {
        return $this->belongsTo(LoginSecurity::userModel(), 'unblocked_by');
    }
}
