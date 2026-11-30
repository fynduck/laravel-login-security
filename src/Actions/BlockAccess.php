<?php

namespace Fynduck\LoginSecurity\Actions;

use Carbon\CarbonInterface;
use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Fynduck\LoginSecurity\Events\AccessBlocked;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\AccessBlock;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\DB;

/**
 * Set an access block and announce it (AccessBlocked). An IP block takes
 * effect on that address's next request through EnsureIpIsNotBlocked; an
 * account block wherever the app checks HasAccessBlocks::isBlocked().
 */
class BlockAccess
{
    public function blockIpAddress(string $ipAddress, AccessBlockSource $source, ?string $reason = null, ?Authenticatable $blockedBy = null, ?CarbonInterface $expiresAt = null): AccessBlock
    {
        return $this->block([
            'type'       => AccessBlockType::Ip,
            'ip_address' => $ipAddress,
            'source'     => $source,
            'reason'     => $reason,
            'blocked_by' => $blockedBy?->getAuthIdentifier(),
            'expires_at' => $expiresAt,
        ]);
    }

    public function blockUser(Authenticatable $user, ?string $reason = null, ?Authenticatable $blockedBy = null, ?CarbonInterface $expiresAt = null, AccessBlockSource $source = AccessBlockSource::Manual): AccessBlock
    {
        return $this->block([
            'type'       => AccessBlockType::User,
            'user_id'    => $user->getAuthIdentifier(),
            'source'     => $source,
            'reason'     => $reason,
            'blocked_by' => $blockedBy?->getAuthIdentifier(),
            'expires_at' => $expiresAt,
        ]);
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function block(array $attributes): AccessBlock
    {
        return DB::transaction(static function () use ($attributes): AccessBlock {
            $accessBlock = LoginSecurity::accessBlockModel()::query()->create($attributes);

            AccessBlocked::dispatch($accessBlock);

            return $accessBlock;
        });
    }
}
