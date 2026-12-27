<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Handler\AttemptLimiter;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use JardisSupport\DbQuery\DbQuery;
use PDO;

/** Loads the latest counted attempts of a key, newest first. */
final class FindRecentAttempts
{
    public function __construct(
        private readonly Closure $executeQuery,
        private readonly string $table,
    ) {
    }

    /**
     * @return list<array{number: int, at: int}> attempt number and unix timestamp
     */
    public function __invoke(string $keyHash, int $limit): array
    {
        $rows = ($this->executeQuery)(
            (new DbQuery())
                ->select('attempt_no, attempted_at')
                ->from($this->table)
                ->where('key_hash')->equals($keyHash)
                ->orderBy('attempt_no', 'DESC')
                ->limit($limit)
        )->fetchAll(PDO::FETCH_ASSOC);

        $utc = new DateTimeZone('UTC');
        $attempts = [];
        foreach ($rows as $row) {
            $attempts[] = [
                'number' => (int) $row['attempt_no'],
                'at' => (new DateTimeImmutable((string) $row['attempted_at'], $utc))->getTimestamp(),
            ];
        }

        return $attempts;
    }
}
