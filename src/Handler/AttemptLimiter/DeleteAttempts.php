<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Handler\AttemptLimiter;

use Closure;
use JardisSupport\DbQuery\DbDelete;

/** Deletes all attempts of a key; an unknown key is a no-op. */
final class DeleteAttempts
{
    public function __construct(
        private readonly Closure $executeQuery,
        private readonly string $table,
    ) {
    }

    public function __invoke(string $keyHash): void
    {
        ($this->executeQuery)(
            (new DbDelete())->from($this->table)->where('key_hash')->equals($keyHash)
        );
    }
}
