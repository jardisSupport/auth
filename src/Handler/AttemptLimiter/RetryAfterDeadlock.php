<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Handler\AttemptLimiter;

use Closure;
use JardisSupport\Contract\DbConnection\DbConnectionInterface;
use JardisSupport\Contract\DbQuery\DbSqlGeneratorInterface;
use PDOException;
use PDOStatement;

/**
 * Wraps the query execution and repeats a single statement the database chose as deadlock victim.
 *
 * Parallel attempts and deletes on the same key can deadlock on MySQL/MariaDB. Inside an open transaction the
 * whole transaction is lost, so the exception goes to its owner.
 */
final class RetryAfterDeadlock
{
    private const MAX_RETRIES = 5;
    private const DEADLOCK_STATES = ['40001', '40P01'];

    public function __construct(
        private readonly Closure $executeQuery,
        private readonly DbConnectionInterface $connection,
    ) {
    }

    public function __invoke(DbSqlGeneratorInterface $builder): PDOStatement
    {
        $inTransaction = $this->connection->inTransaction();

        for ($retries = 0;; $retries++) {
            try {
                return ($this->executeQuery)($builder);
            } catch (PDOException $exception) {
                $isDeadlock = in_array((string) $exception->getCode(), self::DEADLOCK_STATES, true);
                if (!$isDeadlock || $inTransaction || $retries >= self::MAX_RETRIES) {
                    throw $exception;
                }
            }
        }
    }
}
