<?php

namespace Fynduck\LoginSecurity\Tests\Feature;

use Fynduck\LoginSecurity\Actions\BlockAccess;
use Fynduck\LoginSecurity\Enums\AccessBlockSource;
use Fynduck\LoginSecurity\Models\AuthenticationAttempt;
use Fynduck\LoginSecurity\SuspiciousActivityReport;
use Fynduck\LoginSecurity\Tests\TestCase;

class SuspiciousActivityReportTest extends TestCase
{
    public function test_ips_and_emails_at_or_above_the_threshold_busiest_first_with_their_block(): void
    {
        config(['login-security.ignored_types' => ['refresh']]);
        $this->recordAttempts(self::ATTACKER_IP, 'a@example.com', 3);
        $this->recordAttempts(self::ATTACKER_IP, 'b@example.com', 1);
        $this->recordAttempts('198.51.100.7', 'a@example.com', 2);
        $this->recordAttempts('192.0.2.1', 'c@example.com', 9, type: 'refresh');
        resolve(BlockAccess::class)->blockIpAddress(self::ATTACKER_IP, AccessBlockSource::Manual);

        $report = resolve(SuspiciousActivityReport::class);
        $byIpAddress = $report->byIpAddress(now()->subHour(), 2);
        $byEmail = $report->byEmail(now()->subHour(), 3);

        $this->assertSame([self::ATTACKER_IP, '198.51.100.7'], array_column($byIpAddress, 'ip_address'));
        $this->assertSame([4, 2], array_column($byIpAddress, 'attempts'));
        $this->assertSame(['a@example.com', 'b@example.com'], $byIpAddress[0]['emails']);
        $this->assertSame(['blocked', 'suspicious'], array_column($byIpAddress, 'level'));

        $this->assertSame(['a@example.com'], array_column($byEmail, 'email'));
        $this->assertSame([self::ATTACKER_IP, '198.51.100.7'], $byEmail[0]['ip_addresses']);
    }

    private function recordAttempts(string $ipAddress, string $email, int $count, string $type = 'login'): void
    {
        foreach (range(1, $count) as $attempt) {
            AuthenticationAttempt::query()->create([
                'type'       => $type,
                'outcome'    => 'failed',
                'reason'     => 'invalid_credentials',
                'email'      => $email,
                'ip_address' => $ipAddress,
                'method'     => 'POST',
                'path'       => 'sign-in',
            ]);
        }
    }
}
