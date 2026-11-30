<?php

namespace Fynduck\LoginSecurity\Models;

use Fynduck\LoginSecurity\Enums\RiskLevel;
use Fynduck\LoginSecurity\LoginSecurity;
use Fynduck\LoginSecurity\Models\Concerns\SignInHelpers;
use Fynduck\LoginSecurity\Models\Concerns\SignInScopes;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * One successful sign-in (SignInRecorder): the device and location it came
 * from, and how suspicious it was compared with the account's earlier
 * sign-ins (`risk_score`, `risk_level`, `reasons`). `refused_at` is set when
 * a configured response refused it, `denied_at` when the owner said it was
 * not them (DenySignIn). Neither is ever used as a known device, IP or
 * country afterwards.
 */
class SignIn extends Model
{
    use HasUlids;
    use SignInHelpers;
    use SignInScopes;

    public const UPDATED_AT = null;

    protected $fillable = [
        'user_id',
        'ip_address',
        'user_agent',
        'device',
        'country_code',
        'city',
        'latitude',
        'longitude',
        'risk_score',
        'risk_level',
        'reasons',
        'refused_at',
        'denied_at',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'latitude'   => 'float',
            'longitude'  => 'float',
            'risk_score' => 'integer',
            'risk_level' => RiskLevel::class,
            'reasons'    => 'array',
            'refused_at' => 'datetime',
            'denied_at'  => 'datetime',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(LoginSecurity::userModel(), 'user_id');
    }
}
