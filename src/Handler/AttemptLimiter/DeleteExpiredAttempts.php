<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Handler\AttemptLimiter;

use Closure;
use DateTimeImmutable;
use JardisSupport\DbQuery\DbDelete;
use JardisSupport\DbQuery\DbQuery;
use PDO;

/**
 * Deletes expired attempts of all keys, a small batch per call.
 *
 * Reads first and deletes each row by primary key: a range delete would lock index gaps on MySQL/MariaDB
 * and could deadlock with parallel inserts. The expiry is checked again because a number can be reused.
 */
final class DeleteExpiredAttempts
{
    private const BATCH_SIZE = 10;

    public function __construct(
        private readonly Closure $executeQuery,
        private readonly Closure $formatTimestamp,
        private readonly string $table,
    ) {
    }

    public function __invoke(int $now): void
    {
        $limit = ($this->formatTimestamp)(new DateTimeImmutable('@' . $now));

        $rows = ($this->executeQuery)(
            (new DbQuery())
                ->select('key_hash, attempt_no')
                ->from($this->table)
                ->where('expires_at')->lower($limit)
                ->limit(self::BATCH_SIZE)
        )->fetchAll(PDO::FETCH_ASSOC);

        foreach ($rows as $row) {
            ($this->executeQuery)(
                (new DbDelete())
                    ->from($this->table)
                    ->where('key_hash')->equals((string) $row['key_hash'])
                    ->and('attempt_no')->equals((int) $row['attempt_no'])
                    ->and('expires_at')->lower($limit)
            );
        }
    }
}
