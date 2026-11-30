<?php

namespace Fynduck\LoginSecurity\Models;

use Fynduck\LoginSecurity\Enums\AuthenticationAttemptOutcome;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\Concerns\AuthenticationAttemptHelpers;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * One failed sign-in (AuthenticationAttemptRecorder): a wrong password or
 * code, a 429, or a request turned away by a block. Successful sign-ins are
 * not kept here.
 *
 * `type` (the sign-in step, `login` for the password) and `reason` (the
 * error `code`) are plain strings: they name the app's own flows, and an
 * app that extends the model may cast them to its enums. `user_id` is set
 * when the email or challenge belonged to a real account, which is what
 * tells a guess at a known account from a sweep of addresses. Rows are
 * pruned after login-security.retention_days (`model:prune`).
 */
class AuthenticationAttempt extends Model
{
    use AuthenticationAttemptHelpers;
    use HasUlids;

    public const null UPDATED_AT = null;

    protected $fillable = [
        'type',
        'outcome',
        'reason',
        'email',
        'user_id',
        'ip_address',
        'forwarded_for',
        'user_agent',
        'accept_language',
        'referer',
        'origin',
        'method',
        'path',
        'correlation_id',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'outcome' => AuthenticationAttemptOutcome::class,
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(LoginSecurity::userModel(), 'user_id');
    }
}
