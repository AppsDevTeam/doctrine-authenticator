<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\LoginAttempt;
use ADT\DoctrineAuthenticator\LoginThrottleStatus;
use ADT\DoctrineAuthenticator\TooManyLoginAttemptsException;
use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use Doctrine\ORM\EntityManagerInterface;
use Nette\Security\AuthenticationException;
use Tester\Assert;

/**
 * Zamčení účtu účetním limitem (všechny adresy) a cesty zpět: známé zařízení, odemčení
 * administrátorem nebo po obnově hesla, oznámení majiteli.
 *
 * Účetní limit umožňuje cílený DoS - kdo zná e-mail, vyčerpá ho. Známá adresa ho obchází, jenže
 * zařízení na mobilních datech mění adresu pořád, takže bez známého zařízení by se majitel
 * zamčeného účtu nedostal dovnitř ani z vlastního telefonu.
 */

require __DIR__ . '/bootstrap.php';


const MAX_PAIR_ATTEMPTS = 5;
const MAX_ACCOUNT_ATTEMPTS = 10;
const TRUSTED_MULTIPLIER = 4;

const ACCOUNT = 'user@example.com';
const WRONG_PASSWORD = 'nope';
const KNOWN_IP = '192.0.2.10';
const DEVICE = 'f3a9c1e07b5d42e8a1c6d9b04e7f2a35c8b1d6e9f0a4b7c2';
const OTHER_DEVICE = '0d7e4b1a9c6f3e8d2b5a7c0f9e1d4b6a8c3f5e2d7b0a9c4e';


/** @return array{TestAuthenticator, EntityManagerInterface} */
function authenticator(bool $devices = true): array
{
	// Každý test dostává čistou databázi - pokusy z předchozího by mu ujídaly limit.
	$dbFile = tempnam(sys_get_temp_dir(), 'lockout') . '.sqlite';
	register_shutdown_function(fn() => @unlink($dbFile));

	$em = TestAuthenticator::createEntityManagerOn($dbFile);
	$authenticator = new TestAuthenticator($em);
	$authenticator->setLoginAttemptProtection(MAX_PAIR_ATTEMPTS, '-30 minutes', maxAccountAttempts: MAX_ACCOUNT_ATTEMPTS, trustedIpMultiplier: TRUSTED_MULTIPLIER);
	if ($devices) {
		$authenticator->setTrustedDeviceResolver(fn(array $metadata): ?string => $metadata['device'] ?? null);
	}

	return [$authenticator, $em];
}


function expectRejectedNotThrottled(TestAuthenticator $authenticator, string $ip, string $message, array $metadata = []): void
{
	try {
		$authenticator->attempt($ip, ACCOUNT, WRONG_PASSWORD, $metadata);
	} catch (TooManyLoginAttemptsException) {
		Assert::fail($message);
	} catch (AuthenticationException) {
		return;
	}

	Assert::fail('špatné heslo musí být odmítnuto');
}


function expectThrottled(TestAuthenticator $authenticator, string $ip, array $metadata = []): void
{
	Assert::exception(
		fn() => $authenticator->attempt($ip, ACCOUNT, WRONG_PASSWORD, $metadata),
		TooManyLoginAttemptsException::class,
	);
}


/** Útočník střídá adresy, z každé jeden pokus - parový limit nikde nedojde, účetní ano. */
function lockAccount(TestAuthenticator $authenticator, array $metadata = [], string $ipPrefix = '198.51.100.'): void
{
	for ($i = 0; $i < MAX_ACCOUNT_ATTEMPTS; $i++) {
		expectRejectedNotThrottled($authenticator, $ipPrefix . $i, 'účetní limit je ' . MAX_ACCOUNT_ATTEMPTS, $metadata);
	}
}


function authLogTypes(EntityManagerInterface $em, string $type): int
{
	return (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM auth_log WHERE type = ?', [$type]);
}


/** @return list<?string> */
function markerDevices(EntityManagerInterface $em): array
{
	$devices = array_map(fn(LoginAttempt $attempt) => $attempt->getDevice(), $em->getRepository(LoginAttempt::class)->findBy(['successful' => true]));
	sort($devices);
	return $devices;
}


test('známé zařízení na nové adrese obchází účetní limit', function () {
	[$authenticator] = authenticator();
	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, ['device' => DEVICE]);
	lockAccount($authenticator);

	$mobileIp = '203.0.113.50';
	$status = $authenticator->status($mobileIp, ACCOUNT, ['device' => DEVICE]);
	Assert::false($status->isBlocked());
	Assert::same(MAX_PAIR_ATTEMPTS * TRUSTED_MULTIPLIER, $status->remainingAttempts, 'parový rozpočet jako u známé adresy');

	expectRejectedNotThrottled($authenticator, $mobileIp, 'známé zařízení nesmí účetní limit zastavit', ['device' => DEVICE]);
	// Bez metadat platí zařízení z posledního authenticate() - formulář po neúspěchu hlásí tentýž stav
	Assert::same(MAX_PAIR_ATTEMPTS * TRUSTED_MULTIPLIER - 1, $authenticator->status($mobileIp, ACCOUNT)->remainingAttempts);

	Assert::noError(fn() => $authenticator->attempt($mobileIp, ACCOUNT, TestAuthenticator::PASSWORD, ['device' => DEVICE]));
});


test('neznámé zařízení se do účetního limitu počítá a zamčení neobejde', function () {
	[$authenticator] = authenticator();
	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, ['device' => DEVICE]);
	lockAccount($authenticator, ['device' => OTHER_DEVICE]);

	Assert::true($authenticator->isAccountLocked(ACCOUNT));
	Assert::true($authenticator->status('203.0.113.51', ACCOUNT, ['device' => OTHER_DEVICE])->isBlocked());
	expectThrottled($authenticator, '203.0.113.51', ['device' => OTHER_DEVICE]);
	expectThrottled($authenticator, '203.0.113.52');
});


test('bez resolveru zařízení nic nemění', function () {
	[$authenticator, $em] = authenticator(devices: false);
	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, ['device' => DEVICE]);
	lockAccount($authenticator);

	expectThrottled($authenticator, '203.0.113.53', ['device' => DEVICE]);
	Assert::same([null], markerDevices($em));
});


test('ukládá se jen hash zařízení, jeden řádek na adresu, účet a zařízení', function () {
	// Identifikátor zařízení je tajemství jako remember-me token - z databáze nesmí jít použít.
	[$authenticator, $em] = authenticator();
	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, ['device' => DEVICE]);
	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, ['device' => DEVICE]);
	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, ['device' => OTHER_DEVICE]);
	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD);

	$devices = markerDevices($em);
	$expected = [null, LoginAttempt::hashDevice(DEVICE), LoginAttempt::hashDevice(OTHER_DEVICE)];
	sort($expected);
	Assert::same($expected, $devices);
	Assert::same(hash('sha256', DEVICE), LoginAttempt::hashDevice(DEVICE));
});


test('identifikátor zařízení se neuloží ani s metadaty session a auth logu', function () {
	[$authenticator, $em] = authenticator();
	$authenticator->setAuthLog(true);
	$eventMetadata = null;
	$authenticator->onAuthEvent[] = function (string $type, ...$args) use (&$eventMetadata): void {
		$eventMetadata = $args[6];
	};

	$metadata = ['device' => DEVICE, 'app' => ['version' => '1.2', 'device' => DEVICE]];
	$authenticator->sleepIdentity($authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, $metadata));

	$expected = ['app' => ['version' => '1.2']];
	$connection = $em->getConnection();
	Assert::same($expected, json_decode($connection->fetchOne('SELECT metadata FROM session'), true));
	Assert::same($expected, json_decode($connection->fetchOne("SELECT metadata FROM auth_log WHERE type = 'login'"), true));
	Assert::same($expected, $eventMetadata);

	// Zařízení je přesto známé
	lockAccount($authenticator);
	Assert::false($authenticator->status('203.0.113.70', ACCOUNT, $metadata)->isBlocked());
});


test('bez známého zařízení se metadata ukládají beze změny', function () {
	[$authenticator, $em] = authenticator(devices: false);
	$metadata = ['device' => DEVICE, 'app' => '1.2'];
	$authenticator->sleepIdentity($authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, $metadata));

	Assert::same($metadata, json_decode($em->getConnection()->fetchOne('SELECT metadata FROM session'), true));
});


test('onAccountLocked přijde jednou, právě pokusem, kterým účetní limit dojde', function () {
	[$authenticator, $em] = authenticator();
	$authenticator->setAuthLog(true);
	$calls = [];
	$authenticator->onAccountLocked[] = function (string $username, LoginThrottleStatus $status, ?string $context) use (&$calls): void {
		$calls[] = [$username, $status, $context];
	};

	for ($i = 0; $i < MAX_ACCOUNT_ATTEMPTS - 1; $i++) {
		expectRejectedNotThrottled($authenticator, '198.51.100.' . $i, 'limit ještě vyčerpaný není');
	}
	Assert::same([], $calls);

	expectRejectedNotThrottled($authenticator, '198.51.100.99', 'tenhle pokus se ještě počítá');
	Assert::count(1, $calls);
	[$username, $status, $context] = $calls[0];
	Assert::same(ACCOUNT, $username);
	Assert::null($context);
	Assert::true($status->isBlocked());
	Assert::same(0, $status->remainingAttempts);
	Assert::true($status->blockedUntil > new DateTimeImmutable());

	// Odmítnuté pokusy se nepočítají a nové zamčení to není
	for ($i = 0; $i < 3; $i++) {
		expectThrottled($authenticator, '203.0.113.' . $i);
	}
	Assert::count(1, $calls);
	Assert::same(1, authLogTypes($em, 'account_locked'));
	Assert::same(3, authLogTypes($em, 'login_blocked'));
});


test('parový limit účet nezamyká a onAccountLocked nevolá', function () {
	// Parový limit zastaví jen adresu, ze které se hádá - majitel odjinud pokračuje
	[$authenticator] = authenticator();
	$called = false;
	$authenticator->onAccountLocked[] = function () use (&$called): void {
		$called = true;
	};

	for ($i = 0; $i < MAX_PAIR_ATTEMPTS; $i++) {
		expectRejectedNotThrottled($authenticator, '198.51.100.1', 'parový limit je ' . MAX_PAIR_ATTEMPTS);
	}
	expectThrottled($authenticator, '198.51.100.1');

	Assert::false($called);
	Assert::false($authenticator->isAccountLocked(ACCOUNT));
});


test('isAccountLocked nezávisí na adrese ani zařízení toho, kdo se ptá', function () {
	// Administrátor ze známé adresy majitele nesmí vidět zamčený účet jako otevřený
	[$authenticator] = authenticator();
	Assert::false($authenticator->isAccountLocked(ACCOUNT));

	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD, ['device' => DEVICE]);
	lockAccount($authenticator);

	$authenticator->setRemoteAddress(KNOWN_IP);
	Assert::false($authenticator->status(KNOWN_IP, ACCOUNT, ['device' => DEVICE])->isBlocked());
	Assert::true($authenticator->isAccountLocked(ACCOUNT));
	Assert::true($authenticator->isAccountLocked('User@Example.com'));

	$authenticator->setLoginAttemptProtection(0);
	Assert::false($authenticator->isAccountLocked(ACCOUNT), 'vypnutá brzda nezamyká');
});


test('unlockAccount smaže neúspěšné pokusy, známé adresy zůstanou', function () {
	[$authenticator, $em] = authenticator();
	$authenticator->setAuthLog(true);
	$locks = 0;
	$authenticator->onAccountLocked[] = function () use (&$locks): void {
		$locks++;
	};

	$authenticator->attempt(KNOWN_IP, ACCOUNT, TestAuthenticator::PASSWORD);
	lockAccount($authenticator);
	expectThrottled($authenticator, '203.0.113.60');
	Assert::true($authenticator->isAccountLocked(ACCOUNT));

	$authenticator->unlockAccount('USER@example.com');

	Assert::false($authenticator->isAccountLocked(ACCOUNT));
	Assert::same(MAX_PAIR_ATTEMPTS, $authenticator->status('203.0.113.61', ACCOUNT)->remainingAttempts);
	Assert::same(MAX_PAIR_ATTEMPTS * TRUSTED_MULTIPLIER, $authenticator->status(KNOWN_IP, ACCOUNT)->remainingAttempts, 'známá adresa zůstává');
	Assert::same(1, authLogTypes($em, 'account_unlocked'));
	Assert::same(
		1,
		count($em->getRepository(LoginAttempt::class)->findBy(['exception' => TooManyLoginAttemptsException::class])),
		'odmítnutý pokus zůstává v záznamu',
	);

	// Další útok je nové zamčení a oznámí se znovu
	lockAccount($authenticator, ipPrefix: '198.51.101.');
	Assert::same(2, $locks);
	Assert::true($authenticator->isAccountLocked(ACCOUNT));
});


test('unlockAccount nezamčeného účtu smaže pokusy, ale odemčení nehlásí', function () {
	// Po změně hesla se volá vždy - odemčení účtu, který zamčený nebyl, by v auth logu mátlo
	[$authenticator, $em] = authenticator();
	$authenticator->setAuthLog(true);
	for ($i = 0; $i < MAX_PAIR_ATTEMPTS; $i++) {
		expectRejectedNotThrottled($authenticator, '198.51.100.1', 'parový limit je ' . MAX_PAIR_ATTEMPTS);
	}
	Assert::true($authenticator->status('198.51.100.1', ACCOUNT)->isBlocked());

	$authenticator->unlockAccount(ACCOUNT);

	Assert::false($authenticator->status('198.51.100.1', ACCOUNT)->isBlocked());
	Assert::same(0, authLogTypes($em, 'account_unlocked'));
});


test('zamčení se ohlásí, i když souběžné pokusy limit přeskočí', function () {
	// Souběžné pokusy projdou brzdou všechny a zapíšou se najednou: počet skočí z devíti rovnou přes
	// deset a přesnou desítku žádný z nich neuvidí.
	[$authenticator, $em] = authenticator();
	$locks = 0;
	$authenticator->onAccountLocked[] = function () use (&$locks): void {
		$locks++;
	};
	for ($i = 0; $i < MAX_ACCOUNT_ATTEMPTS - 1; $i++) {
		expectRejectedNotThrottled($authenticator, '198.51.100.' . $i, 'limit ještě vyčerpaný není');
	}

	$authenticator->onVerify = function () use ($em): void {
		foreach (['203.0.113.1', '203.0.113.2'] as $ip) {
			$em->persist(new LoginAttempt($ip, ACCOUNT, new AuthenticationException()));
		}
		$em->flush();
	};
	expectRejectedNotThrottled($authenticator, '203.0.113.3', 'brzdou prošel dřív, než limit došel');

	Assert::same(1, $locks);
});


test('pokus, který doběhne až po ohlášení, zamčení neohlásí podruhé', function () {
	[$authenticator, $em] = authenticator();
	$other = new TestAuthenticator($em);
	$other->setLoginAttemptProtection(MAX_PAIR_ATTEMPTS, '-30 minutes', maxAccountAttempts: MAX_ACCOUNT_ATTEMPTS);
	$locks = 0;
	$authenticator->onAccountLocked[] = $other->onAccountLocked[] = function () use (&$locks): void {
		$locks++;
	};
	for ($i = 0; $i < MAX_ACCOUNT_ATTEMPTS - 1; $i++) {
		expectRejectedNotThrottled($authenticator, '198.51.100.' . $i, 'limit ještě vyčerpaný není');
	}

	$authenticator->onVerify = fn() => expectRejectedNotThrottled($other, '203.0.113.1', 'desátý pokus');
	expectRejectedNotThrottled($authenticator, '203.0.113.2', 'brzdou prošel dřív, než limit došel');

	Assert::same(1, $locks);
});


test('po uplynutí okna se další zamčení ohlásí znovu', function () {
	[$authenticator, $em] = authenticator();
	$locks = 0;
	$authenticator->onAccountLocked[] = function () use (&$locks): void {
		$locks++;
	};
	lockAccount($authenticator);
	Assert::same(1, $locks);

	$em->createQuery('UPDATE ' . LoginAttempt::class . ' la SET la.createdAt = :old')
		->setParameter('old', new DateTimeImmutable('-31 minutes'))
		->execute();
	lockAccount($authenticator, ipPrefix: '198.51.101.');
	Assert::same(2, $locks);
});
