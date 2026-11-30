<?php

namespace Fynduck\LoginSecurity\Console;

use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\AccessBlock;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Validator;

/**
 * The way back in when an admin's own IP or account ends up blocked and the
 * admin page is out of reach: lifts every active block on the target.
 */
class UnblockAccess extends Command
{
    protected $signature = 'security:unblock {target : An IP address, or the email of an account}';

    protected $description = 'Lift every active block on an IP address or an account';

    public function handle(): int
    {
        $target = trim((string) $this->argument('target'));
        $accessBlockModel = LoginSecurity::accessBlockModel();

        if (Validator::make(['target' => $target], ['target' => 'ip'])->passes()) {
            $query = $accessBlockModel::query()->active()->onIpAddress($target);
        } else {
            $userModel = LoginSecurity::userModel();
            // A soft-deleted account can still hold a block.
            $userQuery = method_exists($userModel, 'withTrashed') ? $userModel::withTrashed() : $userModel::query();
            $user = $userQuery->where('email', $target)->first();

            if ($user === null) {
                $this->error(trans('login-security::messages.unknown_target', ['target' => $target]));

                return self::FAILURE;
            }

            $query = $accessBlockModel::query()->active()->where('type', AccessBlockType::User)->where('user_id', $user->getKey());
        }

        $accessBlocks = $query->get();
        $accessBlocks->each(static fn (AccessBlock $accessBlock) => $accessBlock->unblock());

        $this->info(trans_choice('login-security::messages.unblocked', $accessBlocks->count(), ['target' => $target]));

        return self::SUCCESS;
    }
}
