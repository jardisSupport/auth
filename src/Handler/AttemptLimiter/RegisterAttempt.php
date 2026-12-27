<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Handler\AttemptLimiter;

use Closure;

/**
 * Counts an attempt unless the key is paused.
 *
 * The attempt takes the number after the latest one it has seen. If a parallel attempt took that number first,
 * the state is read again, so every counted attempt has seen all counted before it.
 */
final class RegisterAttempt
{
    public function __construct(
        private readonly Closure $findRecentAttempts,
        private readonly Closure $calculateRemainingPause,
        private readonly Closure $insertAttempt,
        private readonly Closure $deleteExpiredAttempts,
        private readonly Closure $clock,
    ) {
    }

    /** @return int 0 = allowed and counted, otherwise the seconds left of the pause */
    public function __invoke(string $keyHash, int $max, int $windowSeconds, int $pauseSeconds): int
    {
        for ($conflicts = 0; $conflicts < $max; $conflicts++) {
            $attempts = ($this->findRecentAttempts)($keyHash, $max);
            $now = ($this->clock)();

            $remaining = ($this->calculateRemainingPause)($attempts, $max, $windowSeconds, $pauseSeconds, $now);
            if ($remaining > 0) {
                return $remaining;
            }

            $number = ($attempts[0]['number'] ?? 0) + 1;
            if (($this->insertAttempt)($keyHash, $number, $now, $now + $windowSeconds + $pauseSeconds)) {
                ($this->deleteExpiredAttempts)($now);

                return 0;
            }
        }

        // $max parallel attempts were counted while this one was waiting for its turn.
        return $pauseSeconds;
    }
}
