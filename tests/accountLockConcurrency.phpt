<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use Nette\Security\AuthenticationException;
use Tester\Assert;
use Tester\Environment;

/**
 * Zamčení účtu souběžnými pokusy z více procesů se ohlásí právě jednou.
 *
 * Pokusy zapisované ve stejný okamžik se ve svých transakcích navzájem nevidí. SQLite zápisy řadí za
 * sebe, takže to na ní nejde ukázat - potřebuje MySQL nebo PostgreSQL (viz TestAuthenticator).
 */

require __DIR__ . '/bootstrap.php';


if (!getenv('DOCTRINE_AUTHENTICATOR_TEST_PGSQL')) {
	Environment::skip('Souběh vyžaduje MySQL nebo PostgreSQL v DOCTRINE_AUTHENTICATOR_TEST_PGSQL.');
}
if (!function_exists('pcntl_fork')) {
	Environment::skip('Vyžaduje rozšíření pcntl.');
}

const WORKERS = 12;
const ROUNDS = 40;
const ROUND_LENGTH = 0.15;

$em = TestAuthenticator::createEntityManagerOn('');
$em->getConnection()->close();

$start = microtime(true) + 1;
$pids = [];
for ($worker = 0; $worker < WORKERS; $worker++) {
	if ($pid = pcntl_fork()) {
		$pids[] = $pid;
		continue;
	}

	$authenticator = new TestAuthenticator(TestAuthenticator::createEntityManagerOn('', createSchema: false));
	$authenticator->setLoginAttemptProtection(5, '-30 minutes', maxAccountAttempts: 10);
	$authenticator->setAuthLog(true);
	for ($round = 0; $round < ROUNDS; $round++) {
		while (microtime(true) < $start + $round * ROUND_LENGTH) {
			usleep(50);
		}
		try {
			$authenticator->attempt('198.51.100.' . $worker, "user$round@example.com", 'nope');
		} catch (AuthenticationException) {
		}
	}
	// Bez shutdown funkcí Testeru, výsledek hlásí jen rodič
	posix_kill(getmypid(), SIGKILL);
}
foreach ($pids as $pid) {
	pcntl_waitpid($pid, $status);
}

$locked = $em->getConnection()->fetchFirstColumn("SELECT identity FROM auth_log WHERE type = 'account_locked'");
sort($locked);
$expected = array_map(fn(int $round) => "user$round@example.com", range(0, ROUNDS - 1));
sort($expected);
Assert::same($expected, $locked);
