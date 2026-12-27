<?php

declare(strict_types=1);

namespace JardisSupport\Auth;

use Closure;
use JardisSupport\Auth\Handler\AttemptLimiter\CalculateRemainingPause;
use JardisSupport\Auth\Handler\AttemptLimiter\DeleteAttempts;
use JardisSupport\Auth\Handler\AttemptLimiter\DeleteExpiredAttempts;
use JardisSupport\Auth\Handler\AttemptLimiter\FindRecentAttempts;
use JardisSupport\Auth\Handler\AttemptLimiter\HashAttemptKey;
use JardisSupport\Auth\Handler\AttemptLimiter\InsertAttempt;
use JardisSupport\Auth\Handler\AttemptLimiter\RegisterAttempt;
use JardisSupport\Auth\Handler\AttemptLimiter\RetryAfterDeadlock;
use JardisSupport\Auth\Handler\TokenStore\AssertTableName;
use JardisSupport\Auth\Handler\TokenStore\ExecuteQuery;
use JardisSupport\Auth\Handler\TokenStore\FormatUtcTimestamp;
use JardisSupport\Contract\DbConnection\DbConnectionInterface;

/**
 * Limits attempts per key (failed logins, requested links) on a database connection via jardissupport/dbquery.
 *
 * Call it outside an open transaction: a rollback also takes back the counted attempt, and the guarantee for
 * parallel attempts needs every attempt to be committed at once.
 *
 * Stores only the SHA-256 hash of the key. The table DDL ships in resources/sql/<driver>.sql.
 */
final class AttemptLimiter
{
    private readonly Closure $hashKey;
    private readonly Closure $registerAttempt;
    private readonly Closure $deleteAttempts;

    /**
     * @param (Closure(): int)|null $clock unix timestamp source, defaults to `time()`
     */
    public function __construct(
        DbConnectionInterface $connection,
        string $table = 'auth_attempts',
        ?Closure $clock = null,
    ) {
        $table = (new AssertTableName())->__invoke($table);
        $executeQuery = (new RetryAfterDeadlock(
            (new ExecuteQuery($connection))->__invoke(...),
            $connection,
        ))->__invoke(...);
        $formatTimestamp = (new FormatUtcTimestamp())->__invoke(...);

        $this->hashKey = (new HashAttemptKey())->__invoke(...);
        $this->registerAttempt = (new RegisterAttempt(
            (new FindRecentAttempts($executeQuery, $table))->__invoke(...),
            (new CalculateRemainingPause())->__invoke(...),
            (new InsertAttempt($executeQuery, $formatTimestamp, $table))->__invoke(...),
            (new DeleteExpiredAttempts($executeQuery, $formatTimestamp, $table))->__invoke(...),
            $clock ?? time(...),
        ))->__invoke(...);
        $this->deleteAttempts = (new DeleteAttempts($executeQuery, $table))->__invoke(...);
    }

    /**
     * Counts an attempt before the protected work runs (e.g. before the password is verified).
     *
     * The key is paused once its `$max` latest attempts lie within `$windowSeconds`, for `$pauseSeconds` from the
     * latest of them. A rejected attempt is not counted and does not extend the pause. Parallel attempts never get
     * more than `$max` through; that includes correct ones, as long as none of them has called {@see clear()}.
     *
     * @param string $key taken as is: normalise it (e.g. lower-case an e-mail) and prefix it per purpose
     * @param int $max allowed attempts per window; 0 or less switches the limit off
     *
     * @return int 0 = allowed and counted, otherwise the seconds left of the pause
     */
    public function attempt(string $key, int $max, int $windowSeconds, int $pauseSeconds): int
    {
        if ($max <= 0) {
            return 0;
        }

        return ($this->registerAttempt)(($this->hashKey)($key), $max, $windowSeconds, $pauseSeconds);
    }

    /** Forgets all attempts of the key and ends its pause; call it after success. */
    public function clear(string $key): void
    {
        ($this->deleteAttempts)(($this->hashKey)($key));
    }
}
