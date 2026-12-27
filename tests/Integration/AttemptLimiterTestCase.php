<?php

declare(strict_types=1);

namespace JardisSupport\Auth\Tests\Integration;

use InvalidArgumentException;
use JardisSupport\Auth\AttemptLimiter;
use JardisSupport\Auth\Tests\Support\TokenTable;
use JardisSupport\Contract\DbConnection\DbConnectionInterface;
use PHPUnit\Framework\TestCase;

/** Behaviour of AttemptLimiter against a real database (one subclass per driver). */
abstract class AttemptLimiterTestCase extends TestCase
{
    private const START = 1_800_000_000;

    protected DbConnectionInterface $connection;
    protected string $sqliteFile = '';
    private AttemptLimiter $limiter;
    private int $now = self::START;

    abstract protected function createConnection(): DbConnectionInterface;

    protected function setUp(): void
    {
        $this->connection = $this->createConnection();
        TokenTable::recreate($this->connection);
        $this->limiter = new AttemptLimiter($this->connection, clock: fn (): int => $this->now);
    }

    /**
     * Attempts at the given seconds, with 3 attempts per window.
     *
     * @dataProvider provideCourses
     * @param array<int, int> $expected second => expected result, in order
     */
    public function testAttemptFollowsWindowAndPause(int $window, int $pause, array $expected): void
    {
        $actual = [];
        foreach (array_keys($expected) as $second) {
            $this->now = self::START + $second;
            $actual[$second] = $this->limiter->attempt('login:a@example.org', 3, $window, $pause);
        }

        self::assertSame($expected, $actual);
    }

    /** @return iterable<string, array{int, int, array<int, int>}> */
    public static function provideCourses(): iterable
    {
        yield 'paused from the third attempt on, counted from the latest' => [
            100, 60, [0 => 0, 10 => 0, 20 => 0, 21 => 59, 79 => 1],
        ];
        yield 'rejected attempts neither count nor extend the pause' => [
            100, 100, [0 => 0, 1 => 0, 2 => 0, 50 => 52, 101 => 1, 102 => 0, 103 => 0, 104 => 0, 105 => 99],
        ];
        yield 'attempts spread over more than one window are not paused' => [
            100, 60, [0 => 0, 50 => 0, 100 => 0, 140 => 0, 141 => 59],
        ];
        yield 'pause longer than the window outlives the window' => [
            10, 500, [0 => 0, 1 => 0, 2 => 0, 400 => 102, 502 => 0],
        ];
        yield 'after a pause shorter than the window one attempt is enough for the next pause' => [
            100, 10, [0 => 0, 1 => 0, 2 => 0, 12 => 0, 13 => 9],
        ];
    }

    public function testKeysAreCountedSeparatelyAndStoredAsHash(): void
    {
        self::assertSame(0, $this->limiter->attempt('login:a@example.org', 1, 100, 60));
        self::assertSame(60, $this->limiter->attempt('login:a@example.org', 1, 100, 60));
        self::assertSame(0, $this->limiter->attempt('link:a@example.org', 1, 100, 60));

        self::assertEqualsCanonicalizing(
            [hash('sha256', 'link:a@example.org'), hash('sha256', 'login:a@example.org')],
            $this->storedKeys(),
        );
    }

    public function testClearEndsThePauseOfThisKeyOnly(): void
    {
        $this->limiter->attempt('a', 1, 100, 60);
        $this->limiter->attempt('b', 1, 100, 60);

        $this->limiter->clear('a');
        $this->limiter->clear('unknown');

        self::assertSame(0, $this->limiter->attempt('a', 1, 100, 60));
        self::assertSame(60, $this->limiter->attempt('b', 1, 100, 60));
    }

    /** @dataProvider provideDisabledMax */
    public function testMaxOfZeroOrLessSwitchesTheLimitOff(int $max): void
    {
        self::assertSame(0, $this->limiter->attempt('a', $max, 100, 60));
        self::assertSame(0, $this->limiter->attempt('a', $max, 100, 60));
        self::assertSame([], $this->storedKeys());
    }

    /** @return iterable<string, array{int}> */
    public static function provideDisabledMax(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-1];
    }

    public function testCountedAttemptDeletesExpiredRowsOfOtherKeys(): void
    {
        $this->limiter->attempt('old', 3, 100, 60);
        $this->now += 100;
        $this->limiter->attempt('recent', 3, 100, 60);
        $this->now += 61;

        $this->limiter->attempt('new', 3, 100, 60);

        self::assertEqualsCanonicalizing(
            [hash('sha256', 'new'), hash('sha256', 'recent')],
            $this->storedKeys(),
        );
    }

    public function testParallelAttemptsLetExactlyMaxThrough(): void
    {
        $this->storeExpiredAttempts(60);

        $results = $this->runParallel(clients: 20, max: 5, clear: false);

        $rejected = array_filter($results, static fn (int $result): bool => $result > 0);
        self::assertCount(20, $results);
        self::assertCount(15, $rejected);
        self::assertGreaterThan(890, min($rejected));
    }

    public function testParallelSuccessfulAttemptsUpToMaxAllPassAndLeaveNoPause(): void
    {
        $results = $this->runParallel(clients: 5, max: 5, clear: true);

        self::assertSame([0, 0, 0, 0, 0], $results);
        self::assertSame([], $this->storedKeys());
    }

    public function testInvalidTableNameIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AttemptLimiter($this->connection, 'auth_attempts; DROP TABLE x');
    }

    /** @return list<string> */
    private function storedKeys(): array
    {
        $keys = $this->connection->pdo()
            ->query('SELECT DISTINCT key_hash FROM auth_attempts')
            ->fetchAll(\PDO::FETCH_COLUMN);

        return array_values($keys);
    }

    private function storeExpiredAttempts(int $count): void
    {
        $past = new AttemptLimiter($this->connection, clock: static fn (): int => 1_600_000_000);
        for ($i = 0; $i < $count; $i++) {
            $past->attempt('expired-' . $i, 5, 900, 900);
        }
    }

    /**
     * Starts real processes, releases them together and returns their results.
     *
     * @return list<int>
     */
    private function runParallel(int $clients, int $max, bool $clear): array
    {
        $command = [
            PHP_BINARY, dirname(__DIR__) . '/Support/attempt-worker.php',
            $this->sqliteFile, 'login:a@example.org', (string) $max, $clear ? '1' : '0',
        ];
        $processes = [];
        $pipes = [];
        for ($i = 0; $i < $clients; $i++) {
            $process = proc_open(
                $command,
                [['pipe', 'r'], ['pipe', 'w'], STDERR],
                $pipes[$i],
                null,
                ['XDEBUG_MODE' => 'off'] + getenv(),
            );
            self::assertIsResource($process);
            $processes[$i] = $process;
        }
        foreach ($pipes as $pipe) {
            self::assertSame("ready\n", fgets($pipe[1]));
        }
        foreach ($pipes as $pipe) {
            fwrite($pipe[0], "go\n");
        }

        $results = [];
        foreach ($pipes as $i => $pipe) {
            $output = trim((string) stream_get_contents($pipe[1]));
            self::assertSame(0, proc_close($processes[$i]));
            self::assertMatchesRegularExpression('/^\d+$/', $output);
            $results[] = (int) $output;
        }

        return $results;
    }
}
