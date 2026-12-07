<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\LoginAttempt;
use ADT\DoctrineAuthenticator\OTP\OnetimeToken;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenService;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenTypeEnum;
use ADT\DoctrineAuthenticator\OTP\SecurityUser;
use ADT\DoctrineAuthenticator\StorageEntity;
use ADT\DoctrineAuthenticator\Tests\Entity\TestOtpUser;
use ADT\DoctrineAuthenticator\Tests\Entity\TestUser;
use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use ADT\DoctrineAuthenticator\Tests\TestOnetimeTokenAuthenticator;
use ADT\DoctrineAuthenticator\Tests\TestUserStorage;
use Nette\Security\AuthenticationException;
use Nette\Security\SimpleIdentity;
use Tester\Assert;

/**
 * Session a jednorázové tokeny (audit sobitecr: SEC-010, SEC-011, SEC-016, SEC-025).
 */

require __DIR__ . '/bootstrap.php';

$dbFile = tempnam(sys_get_temp_dir(), 'sec') . '.sqlite';
register_shutdown_function(fn() => @unlink($dbFile));
$entityDirs = [__DIR__ . '/Fixtures/Entity'];

$em = TestAuthenticator::createEntityManagerOn($dbFile, $entityDirs);
$user = new TestOtpUser('jan@example.com');
$em->persist($user);
$em->persist(new TestUser('u1'));
$em->flush();

$tokens = new OnetimeTokenService($em);


test('do login_attempt se misto tokenu zapise jen jeho hash, text vyjimky token nenese', function () use ($em, $tokens, $user) {
	$authenticator = new TestOnetimeTokenAuthenticator($em);
	$authenticator->setLoginAttemptProtection(5);
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, new DateTimeImmutable('+1 hour'), $user, checkLimit: false);

	$authenticator->authenticate($token);
	$exception = Assert::exception(fn() => $authenticator->authenticate('NEPLATNY-TOKEN'), AuthenticationException::class);

	Assert::notContains('NEPLATNY-TOKEN', $exception->getMessage());
	$stored = implode("\n", array_map(
		fn(LoginAttempt $attempt) => json_encode((array) $attempt),
		$em->getRepository(LoginAttempt::class)->findAll(),
	));
	Assert::notContains($token, $stored);
	Assert::notContains('NEPLATNY-TOKEN', $stored);
	Assert::contains('token:' . hash('sha256', 'NEPLATNY-TOKEN'), $stored);
});


test('neaktivni identita se tokenem neprihlasi', function () use ($em, $tokens, $user) {
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, new DateTimeImmutable('+1 hour'), $user, checkLimit: false);
	$user->setIsActive(false);
	$em->flush();

	try {
		Assert::exception(fn() => new TestOnetimeTokenAuthenticator($em)->authenticate($token), AuthenticationException::class);
	} finally {
		$user->setIsActive(true);
		$em->flush();
	}
});


test('token dokonci prihlaseni jen jednou, i kdyz ho overily dva soubezne requesty', function () use ($em, $tokens, $user) {
	$authenticator = new TestOnetimeTokenAuthenticator($em);
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, new DateTimeImmutable('+1 hour'), $user, checkLimit: false);

	// oba requesty token ověřily dřív, než ho kterýkoli označil jako použitý
	$prvni = $authenticator->authenticate($token);
	$prvniToken = $prvni->getOnetimeToken();
	$druhy = $authenticator->authenticate($token);

	$securityUser = new SecurityUser($em, new TestUserStorage(), $authenticator);
	$securityUser->login($prvni);
	Assert::true($securityUser->isLoggedIn());

	$druhy->setOnetimeToken($prvniToken);
	$jiny = new SecurityUser($em, new TestUserStorage(), $authenticator);
	Assert::exception(fn() => $jiny->login($druhy), AuthenticationException::class);
	Assert::false($jiny->isLoggedIn());
});


/** Další request: nový EntityManager i autentizátor, jen databáze je stejná */
function wakeup(string $dbFile, array $entityDirs, string $token, ?string $absolute = null): ?object
{
	$authenticator = new TestAuthenticator(TestAuthenticator::createEntityManagerOn($dbFile, $entityDirs, createSchema: false));
	$authenticator->setAuthLog(true);
	$authenticator->setAbsoluteExpirationCallback(fn(TestUser $identity): ?string => $absolute);

	return $authenticator->wakeupIdentity(new SimpleIdentity($token));
}


test('deaktivovana identita prijde o session, kterou uz ma', function () use ($em, $dbFile, $entityDirs) {
	$token = new TestAuthenticator($em)->sleepIdentity($em->find(TestUser::class, 'u1'))->getId();
	Assert::type(TestUser::class, wakeup($dbFile, $entityDirs, $token));

	$em->find(TestUser::class, 'u1')->setIsActive(false);
	$em->flush();
	try {
		Assert::null(wakeup($dbFile, $entityDirs, $token));
	} finally {
		$em->find(TestUser::class, 'u1')->setIsActive(true);
		$em->flush();
	}

	// session je ukončená, ne jen dočasně odmítnutá, a v auth logu je proč
	Assert::null(wakeup($dbFile, $entityDirs, $token));
	Assert::same(
		['logout', 'identity is not active'],
		array_values($em->getConnection()->fetchNumeric('SELECT type, reason FROM auth_log ORDER BY id DESC LIMIT 1')),
	);
});


test('absolutni limit ukonci session i pri aktivite', function () use ($em, $dbFile, $entityDirs) {
	$token = new TestAuthenticator($em)->sleepIdentity($em->find(TestUser::class, 'u1'))->getId();
	$column = $em->getClassMetadata(StorageEntity::class)->getColumnName('createdAt');
	$em->getConnection()->executeStatement("UPDATE session SET $column = ?", [new DateTimeImmutable('-13 hours')->format('Y-m-d H:i:s')]);

	Assert::type(TestUser::class, wakeup($dbFile, $entityDirs, $token));
	Assert::type(TestUser::class, wakeup($dbFile, $entityDirs, $token, '14 hours'));
	Assert::null(wakeup($dbFile, $entityDirs, $token, '12 hours'));

	// ukončená i v přehledu aktivních session
	$validUntil = $em->getClassMetadata(StorageEntity::class)->getColumnName('validUntil');
	Assert::true(new DateTimeImmutable($em->getConnection()->fetchOne("SELECT $validUntil FROM session WHERE token = ?", [hash('sha256', $token)]) ?: 'now') <= new DateTimeImmutable());
});


/** Typy a důvody událostí session v auth logu, od nejstarší */
function sessionEvents(Doctrine\ORM\EntityManagerInterface $em, string $token): array
{
	$sessionId = $em->getConnection()->fetchOne('SELECT id FROM session WHERE token = ?', [hash('sha256', $token)]);
	$column = $em->getClassMetadata(ADT\DoctrineAuthenticator\AuthLog::class)->getColumnName('storageEntityId');

	return $em->getConnection()->fetchAllNumeric("SELECT type, reason FROM auth_log WHERE $column = ? ORDER BY id", [$sessionId]);
}


test('vyprsenou session ohlasi jen prvni request s jeji cookie a validUntil zustane', function () use ($em, $dbFile, $entityDirs) {
	$token = new TestAuthenticator($em)->sleepIdentity($em->find(TestUser::class, 'u1'))->getId();
	$validUntil = $em->getClassMetadata(StorageEntity::class)->getColumnName('validUntil');
	$expiredAt = new DateTimeImmutable('-1 hour')->format('Y-m-d H:i:s');
	$em->getConnection()->executeStatement("UPDATE session SET $validUntil = ? WHERE token = ?", [$expiredAt, hash('sha256', $token)]);

	Assert::null(wakeup($dbFile, $entityDirs, $token));
	Assert::null(wakeup($dbFile, $entityDirs, $token));

	Assert::same([['logout', 'expiration']], sessionEvents($em, $token));
	Assert::same($expiredAt, $em->getConnection()->fetchOne("SELECT $validUntil FROM session WHERE token = ?", [hash('sha256', $token)]));
});


test('cookie uz ukoncene session neohlasi navic vyprseni', function () use ($em, $dbFile, $entityDirs) {
	$authenticator = new TestAuthenticator($em);
	$authenticator->setAuthLog(true);
	$token = $authenticator->sleepIdentity($em->find(TestUser::class, 'u1'))->getId();
	$authenticator->clearSession($authenticator->getCurrentSessionId());
	sleep(1);

	Assert::null(wakeup($dbFile, $entityDirs, $token));

	Assert::same([['login', null], ['logout', null]], sessionEvents($em, $token));
});


test('uspesne prihlaseni tokenem nezalozi radek znameho uctu v login_attempt', function () use ($em, $tokens, $user) {
	$authenticator = new TestOnetimeTokenAuthenticator($em);
	$authenticator->setLoginAttemptProtection(5);
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, new DateTimeImmutable('+1 hour'), $user, checkLimit: false);
	$before = count($em->getRepository(LoginAttempt::class)->findAll());

	$authenticator->authenticate($token);

	Assert::count($before, $em->getRepository(LoginAttempt::class)->findAll());
});
