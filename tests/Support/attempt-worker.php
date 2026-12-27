<?php

declare(strict_types=1);

/*
 * One parallel client of AttemptLimiter, started by AttemptLimiterTestCase.
 * Arguments: sqlite file (or '' for MariaDB), key, max, '1' to clear after an allowed attempt.
 * Reports "ready", waits for a line on STDIN, then prints the result of attempt().
 */

use JardisAdapter\DbConnection\Factory\ConnectionFactory;
use JardisSupport\Auth\AttemptLimiter;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

[, $file, $key, $max, $clear] = $argv;

$connection = $file !== ''
    ? (new ConnectionFactory())->sqlite($file)
    : (new ConnectionFactory())->mysql(
        host: (string) getenv('MARIADB_HOST'),
        user: (string) getenv('MARIADB_USER'),
        password: (string) getenv('MARIADB_PASSWORD'),
        database: (string) getenv('MARIADB_DATABASE'),
        port: (int) getenv('MARIADB_PORT'),
    );
$connection->connect();
$limiter = new AttemptLimiter($connection);

echo "ready\n";
fgets(STDIN);

$result = $limiter->attempt($key, (int) $max, 900, 900);
if ($clear === '1' && $result === 0) {
    $limiter->clear($key);
}
echo $result . "\n";
