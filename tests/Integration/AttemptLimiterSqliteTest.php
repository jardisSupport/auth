<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Tests\Integration;

use JardisAdapter\DbConnection\Factory\ConnectionFactory;
use JardisSupport\Contract\DbConnection\DbConnectionInterface;

/** AttemptLimiter against a SQLite file, so that parallel processes share it. */
final class AttemptLimiterSqliteTest extends AttemptLimiterTestCase
{
    protected function createConnection(): DbConnectionInterface
    {
        $this->sqliteFile = (string) tempnam(sys_get_temp_dir(), 'auth-attempts-');

        return (new ConnectionFactory())->sqlite($this->sqliteFile);
    }

    protected function tearDown(): void
    {
        $this->connection->disconnect();
        array_map(unlink(...), glob($this->sqliteFile . '*') ?: []);
    }
}
