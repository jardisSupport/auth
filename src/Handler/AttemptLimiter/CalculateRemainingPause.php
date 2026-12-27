<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Handler\AttemptLimiter;

/**
 * Seconds left of the pause, 0 if there is none.
 *
 * A pause exists when the `$max` latest attempts lie within one window; it runs from the latest of them.
 */
final class CalculateRemainingPause
{
    /**
     * @param list<array{number: int, at: int}> $attempts newest first, at most `$max`
     */
    public function __invoke(array $attempts, int $max, int $windowSeconds, int $pauseSeconds, int $now): int
    {
        if (count($attempts) < $max) {
            return 0;
        }

        $latest = $attempts[0]['at'];
        $earliest = $attempts[$max - 1]['at'];

        if ($latest - $earliest >= $windowSeconds) {
            return 0;
        }

        return max(0, $latest + $pauseSeconds - $now);
    }
}
