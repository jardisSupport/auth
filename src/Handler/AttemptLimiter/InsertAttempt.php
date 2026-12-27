<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Handler\AttemptLimiter;

use Closure;
use DateTimeImmutable;
use JardisSupport\DbQuery\DbInsert;

/**
 * Inserts one attempt under its number; false if a parallel attempt already took that number.
 *
 * The primary key (key_hash, attempt_no) decides, so no lock and no transaction is needed.
 */
final class InsertAttempt
{
    public function __construct(
        private readonly Closure $executeQuery,
        private readonly Closure $formatTimestamp,
        private readonly string $table,
    ) {
    }

    public function __invoke(string $keyHash, int $number, int $attemptedAt, int $expiresAt): bool
    {
        return ($this->executeQuery)(
            (new DbInsert())->into($this->table)->set([
                'key_hash' => $keyHash,
                'attempt_no' => $number,
                'attempted_at' => ($this->formatTimestamp)(new DateTimeImmutable('@' . $attemptedAt)),
                'expires_at' => ($this->formatTimestamp)(new DateTimeImmutable('@' . $expiresAt)),
            ])->orIgnore()
        )->rowCount() === 1;
    }
}
