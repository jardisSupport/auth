<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Tests\Integration\Handler\AttemptLimiter;

use JardisAdapter\DbConnection\Factory\ConnectionFactory;
use JardisSupport\Auth\Handler\AttemptLimiter\RetryAfterDeadlock;
use JardisSupport\DbQuery\DbQuery;
use PDOException;
use PDOStatement;
use PHPUnit\Framework\TestCase;

final class RetryAfterDeadlockTest extends TestCase
{
    /**
     * @dataProvider provideFailures
     * @param int $expectedCalls executions until success or the exception
     */
    public function testRepeatsOnlyADeadlockOutsideATransaction(
        string $sqlState,
        int $failures,
        bool $inTransaction,
        int $expectedCalls,
        bool $succeeds,
    ): void {
        $connection = (new ConnectionFactory())->sqlite();
        if ($inTransaction) {
            $connection->beginTransaction();
        }
        $calls = 0;
        $execute = static function () use (&$calls, $failures, $sqlState): PDOStatement {
            if (++$calls <= $failures) {
                $exception = new class ('failed') extends PDOException {
                    public function withState(string $sqlState): self
                    {
                        $this->code = $sqlState;

                        return $this;
                    }
                };
                throw $exception->withState($sqlState);
            }

            return new PDOStatement();
        };

        $succeeded = true;
        try {
            (new RetryAfterDeadlock($execute, $connection))(new DbQuery());
        } catch (PDOException) {
            $succeeded = false;
        }

        self::assertSame([$expectedCalls, $succeeds], [$calls, $succeeded]);
    }

    /** @return iterable<string, array{string, int, bool, int, bool}> */
    public static function provideFailures(): iterable
    {
        yield 'MySQL/MariaDB deadlock' => ['40001', 2, false, 3, true];
        yield 'PostgreSQL deadlock' => ['40P01', 1, false, 2, true];
        yield 'lasting deadlock gives up' => ['40001', 99, false, 6, false];
        yield 'open transaction belongs to the caller' => ['40001', 1, true, 1, false];
        yield 'any other error' => ['42S02', 1, false, 1, false];
    }
}
