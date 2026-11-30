<?php

namespace Fynduck\LoginSecurity;

use Carbon\CarbonInterface;
use Fynduck\LoginSecurity\Enums\AccessBlockType;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Date;

/**
 * The IPs and email addresses with at least `$threshold` failed sign-ins
 * since `$since`, busiest first, each with what is known about it: when it
 * started and last tried, the addresses an IP tried (or the IPs an address
 * was tried from), the browsers seen, and whether a block is in force —
 * `level` is `blocked` then, `suspicious` otherwise. The
 * login-security.ignored_types are left out, as in BruteForceDetector.
 */
class SuspiciousActivityReport
{
    /**
     * More rows than an admin can act on is a gateway problem, not a list.
     */
    private const int LIMIT = 200;

    /**
     * @return list<array<string, mixed>>
     */
    public function byIpAddress(CarbonInterface $since, int $threshold): array
    {
        $groups = $this->groups('ip_address', $since, $threshold);

        if ($groups->isEmpty()) {
            return [];
        }

        $ipAddresses = $groups->pluck('ip_address')->all();
        $details = $this->details('ip_address', $ipAddresses, $since);
        $blocked = LoginSecurity::accessBlockModel()::query()->active()->where('type', AccessBlockType::Ip)->whereIn('ip_address', $ipAddresses)->pluck('ip_address')->flip();

        return $groups->map(static fn (object $group): array => [
            'ip_address'       => $group->ip_address,
            'attempts'         => (int) $group->attempts,
            'first_attempt_at' => Date::parse($group->first_attempt_at),
            'last_attempt_at'  => Date::parse($group->last_attempt_at),
            'emails'           => $details->get($group->ip_address, collect())->pluck('email')->filter()->unique()->values()->all(),
            'user_agents'      => $details->get($group->ip_address, collect())->pluck('user_agent')->filter()->unique()->values()->all(),
            'is_blocked'       => $blocked->has($group->ip_address),
            'level'            => $blocked->has($group->ip_address) ? 'blocked' : 'suspicious',
        ])->values()->all();
    }

    /**
     * `user_id` is the account the address belongs to, if any; `is_blocked`
     * is that account's block.
     *
     * @return list<array<string, mixed>>
     */
    public function byEmail(CarbonInterface $since, int $threshold): array
    {
        $groups = $this->groups('email', $since, $threshold, extraColumns: 'max(user_id) as user_id');

        if ($groups->isEmpty()) {
            return [];
        }

        $details = $this->details('email', $groups->pluck('email')->all(), $since);
        $blocked = LoginSecurity::accessBlockModel()::query()->active()->where('type', AccessBlockType::User)->whereIn('user_id', $groups->pluck('user_id')->filter()->all())->pluck('user_id')->flip();

        return $groups->map(static fn (object $group): array => [
            'email'            => $group->email,
            'user_id'          => $group->user_id,
            'attempts'         => (int) $group->attempts,
            'first_attempt_at' => Date::parse($group->first_attempt_at),
            'last_attempt_at'  => Date::parse($group->last_attempt_at),
            'ip_addresses'     => $details->get($group->email, collect())->pluck('ip_address')->filter()->unique()->values()->all(),
            'user_agents'      => $details->get($group->email, collect())->pluck('user_agent')->filter()->unique()->values()->all(),
            'is_blocked'       => $group->user_id !== null && $blocked->has($group->user_id),
            'level'            => $group->user_id !== null && $blocked->has($group->user_id) ? 'blocked' : 'suspicious',
        ])->values()->all();
    }

    /**
     * @return Collection<int, object>
     */
    private function groups(string $column, CarbonInterface $since, int $threshold, ?string $extraColumns = null): Collection
    {
        return LoginSecurity::authenticationAttemptModel()::query()
            ->toBase()
            ->select($column)
            ->selectRaw('count(*) as attempts, min(created_at) as first_attempt_at, max(created_at) as last_attempt_at' . ($extraColumns !== null ? ", {$extraColumns}" : ''))
            ->where('created_at', '>=', $since)
            ->whereNotIn('type', LoginSecurity::ignoredAttemptTypes())
            ->whereNotNull($column)
            ->groupBy($column)
            ->havingRaw('count(*) >= ?', [$threshold])
            ->orderByDesc('attempts')
            ->orderByDesc('last_attempt_at')
            ->limit(self::LIMIT)
            ->get();
    }

    /**
     * The distinct (ip, email, browser) triples behind each group.
     *
     * @param  list<string>  $values
     * @return Collection<string, Collection<int, object>>
     */
    private function details(string $column, array $values, CarbonInterface $since): Collection
    {
        return LoginSecurity::authenticationAttemptModel()::query()
            ->toBase()
            ->select(['ip_address', 'email', 'user_agent'])
            ->distinct()
            ->where('created_at', '>=', $since)
            ->whereNotIn('type', LoginSecurity::ignoredAttemptTypes())
            ->whereIn($column, $values)
            ->get()
            ->groupBy($column);
    }
}
