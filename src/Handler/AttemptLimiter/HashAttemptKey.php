<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Handler\AttemptLimiter;

/** Turns the caller's key into the stored SHA-256 hash; the plain key never reaches the table. */
final class HashAttemptKey
{
    public function __invoke(string $key): string
    {
        return hash('sha256', $key);
    }
}
