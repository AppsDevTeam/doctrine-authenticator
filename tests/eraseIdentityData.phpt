<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\AuthLog;
use ADT\DoctrineAuthenticator\LoginAttempt;
use ADT\DoctrineAuthenticator\OTP\OnetimeToken;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenService;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenTypeEnum;
use ADT\DoctrineAuthenticator\StorageEntity;
use ADT\DoctrineAuthenticator\Tests\Entity\TestOtpUser;
use ADT\DoctrineAuthenticator\Tests\Entity\TestUser;
use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use ADT\DoctrineAuthenticator\Tests\TestOnetimeTokenAuthenticator;
use Doctrine\ORM\EntityManagerInterface;
use Nette\Security\AuthenticationException;
use Nette\Security\SimpleIdentity;
use Tester\Assert;

/**
 * Výmaz toho, co knihovna drží o identitě, při smazání účtu (GDPR): session, auth log, pokusy
 * o přihlášení pod jejími kontakty a jednorázové tokeny. Cizí záznamy - i podobně vypadajícího
 * kontaktu - zůstanou.
 */

require __DIR__ . '/bootstrap.php';

$entityDirs = [__DIR__ . '/Fixtures/Entity'];

/** @return array{EntityManagerInterface, TestOtpUser, TestOtpUser, string} */
function database(array $entityDirs): array
{
	$dbFile = tempnam(sys_get_temp_dir(), 'erase') . '.sqlite';
	register_shutdown_function(fn() => @unlink($dbFile));

	$em = TestAuthenticator::createEntityManagerOn($dbFile, $entityDirs);
	$jan = new TestOtpUser('jan@example.com');
	$eva = new TestOtpUser('eva@example.com');
	$em->persist($jan);
	$em->persist($eva);
	$em->flush();

	return [$em, $jan, $eva, $dbFile];
}

function authenticator(EntityManagerInterface $em): TestOnetimeTokenAuthenticator
{
	$authenticator = new TestOnetimeTokenAuthenticator($em);
	$authenticator->setLoginAttemptProtection(10);
	$authenticator->setAuthLog(true);
	return $authenticator;
}

/** Přihlášení, neúspěšné pokusy a tokeny identity pod jejím kontaktem; vrací token její session. */
function activity(EntityManagerInterface $em, TestOtpUser $identity, string $phone): string
{
	$authenticator = authenticator($em);
	$tokens = new OnetimeTokenService($em);
	$validUntil = new DateTimeImmutable('+1 hour');

	$sessionToken = $authenticator->sleepIdentity($identity)->getId();
	Assert::exception(fn() => $authenticator->authenticate($identity->getEmail(), 'spatne-heslo'), AuthenticationException::class);

	$tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $identity, checkLimit: false);
	$tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: $phone, length: 4, checkLimit: false);

	// neúspěšné přihlášení platným tokenem neaktivní identity zapíše 'token:<hash>'
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $identity, checkLimit: false);
	$identity->setIsActive(false);
	$em->flush();
	Assert::exception(fn() => $authenticator->authenticate($token), AuthenticationException::class);
	$identity->setIsActive(true);
	$em->flush();

	return $sessionToken;
}

/** @return array<string, int> počty řádků, které nesou jméno, id nebo hash tokenu */
function traces(EntityManagerInterface $em, TestOtpUser $identity, string $phone): array
{
	$em->clear();
	$tokenHashes = array_map(
		fn(OnetimeToken $t) => 'token:' . $t->getToken(),
		array_filter($em->getRepository(OnetimeToken::class)->findAll(), fn(OnetimeToken $t) => $t->getObjectId() === $identity->getId() || $t->getIdentifier() === $phone),
	);
	$names = [$identity->getEmail(), ...$tokenHashes];

	return [
		'session' => count($em->getRepository(StorageEntity::class)->findBy(['objectId' => (string) $identity->getId()])),
		'onetime_token' => count($tokenHashes),
		'login_attempt' => count(array_filter($em->getRepository(LoginAttempt::class)->findAll(), fn(LoginAttempt $a) => in_array($a->getUsername(), $names, true))),
		'auth_log' => count(array_filter($em->getRepository(AuthLog::class)->findAll(), fn(AuthLog $l) => $l->getObjectId() === (string) $identity->getId() || in_array($l->getIdentity(), $names, true))),
	];
}


test('smaze session, auth log, pokusy a tokeny identity, cizi zaznamy zustanou', function () use ($entityDirs) {
	[$em, $jan, $eva, $dbFile] = database($entityDirs);
	$janSession = activity($em, $jan, '+420777000001');
	activity($em, $eva, '+420777000002');
	// podobně vypadající kontakt někoho jiného
	Assert::exception(fn() => authenticator($em)->authenticate('jan@exámple.com', 'x'), AuthenticationException::class);

	Assert::same(['session' => 1, 'onetime_token' => 3, 'login_attempt' => 2, 'auth_log' => 3], traces($em, $jan, '+420777000001'));
	$evaBefore = traces($em, $eva, '+420777000002');

	authenticator($em)->eraseIdentityData($em->find(TestOtpUser::class, $jan->getId()), ['JAN@example.com', '+420777000001']);

	Assert::same(['session' => 0, 'onetime_token' => 0, 'login_attempt' => 0, 'auth_log' => 0], traces($em, $jan, '+420777000001'));
	Assert::same($evaBefore, traces($em, $eva, '+420777000002'));
	Assert::same(1, count($em->getRepository(LoginAttempt::class)->findBy(['username' => 'jan@exámple.com'])));

	// session přestala platit hned
	$next = authenticator(TestAuthenticator::createEntityManagerOn($dbFile, $entityDirs, createSchema: false));
	Assert::null($next->wakeupIdentity(new SimpleIdentity($janSession)));
});


test('kontakt se najde i v zaznamech s jinak napsanymi velkymi pismeny', function () use ($entityDirs) {
	// SQLite i PostgreSQL porovnavaji `=` a IN s ohledem na velikost pismen, MySQL kolace *_ci ne
	[$em, $jan] = database($entityDirs);
	$authenticator = authenticator($em);
	Assert::exception(fn() => $authenticator->authenticate('Jan@Example.COM', 'spatne-heslo'), AuthenticationException::class);
	new OnetimeTokenService($em)->saveToken(OnetimeTokenTypeEnum::VERIFICATION, new DateTimeImmutable('+1 hour'), identifier: 'JAN@example.com', length: 4, checkLimit: false);

	authenticator($em)->eraseIdentityData($em->find(TestOtpUser::class, $jan->getId()), ['jan@example.com']);

	$em->clear();
	Assert::same([], $em->getRepository(LoginAttempt::class)->findAll());
	Assert::same([], $em->getRepository(AuthLog::class)->findAll());
	Assert::same([], $em->getRepository(OnetimeToken::class)->findAll());
});


test('v transakci projektu se pri chybe nic nesmaze', function () use ($entityDirs) {
	[$em, $jan] = database($entityDirs);
	activity($em, $jan, '+420777000001');
	$before = traces($em, $jan, '+420777000001');

	Assert::exception(fn() => $em->wrapInTransaction(function () use ($em, $jan) {
		authenticator($em)->eraseIdentityData($em->find(TestOtpUser::class, $jan->getId()), ['jan@example.com', '+420777000001']);
		throw new RuntimeException('smazání účtu selhalo');
	}), RuntimeException::class);

	Assert::same($before, traces($em, $jan, '+420777000001'));
});


test('zaznamy ulozene z Doctrine proxy se smazou, stejne id jine tridy zustane', function () use ($entityDirs) {
	[$em, $jan] = database($entityDirs);
	activity($em, $jan, '+420777000001');
	$em->persist(new TestUser((string) $jan->getId()));
	$em->flush();
	new TestAuthenticator($em)->sleepIdentity($em->find(TestUser::class, (string) $jan->getId()));

	foreach ([StorageEntity::class, OnetimeToken::class] as $entityClass) {
		$metadata = $em->getClassMetadata($entityClass);
		$em->getConnection()->executeStatement(
			sprintf('UPDATE %s SET %s = ? WHERE %s = ?', $metadata->getTableName(), $metadata->getColumnName('objectClass'), $metadata->getColumnName('objectClass')),
			['Proxies\\__CG__\\' . TestOtpUser::class, TestOtpUser::class],
		);
	}

	authenticator($em)->eraseIdentityData($em->find(TestOtpUser::class, $jan->getId()));

	$em->clear();
	Assert::same([TestUser::class], array_map(fn(StorageEntity $s) => $s->getObjectClass(), $em->getRepository(StorageEntity::class)->findAll()));
	Assert::same([], $em->getRepository(OnetimeToken::class)->findBy(['objectId' => $jan->getId()]));
});


test('zakladni autentizator bez jednorazovych tokenu smaze session a pokusy', function () use ($entityDirs) {
	[$em] = database($entityDirs);
	$em->persist($user = new TestUser('u1'));
	$em->flush();
	$authenticator = new TestAuthenticator($em);
	$authenticator->setLoginAttemptProtection(10);
	$authenticator->sleepIdentity($user);
	Assert::exception(fn() => $authenticator->attempt('10.0.0.1', 'u1@example.com', 'spatne'), AuthenticationException::class);

	$authenticator->eraseIdentityData($user, ['u1@example.com', null]);

	Assert::same([], $em->getRepository(StorageEntity::class)->findAll());
	Assert::same([], $em->getRepository(LoginAttempt::class)->findAll());
});


test('identita bez id (po remove a flush) vyhodi vyjimku, nic se nesmaze', function () use ($entityDirs) {
	[$em, $jan] = database($entityDirs);
	activity($em, $jan, '+420777000001');
	$jan = $em->find(TestOtpUser::class, $jan->getId());
	$em->remove($jan);
	$em->flush();
	$attempts = count($em->getRepository(LoginAttempt::class)->findAll());

	Assert::exception(fn() => authenticator($em)->eraseIdentityData($jan, ['jan@example.com', '+420777000001']), InvalidArgumentException::class);
	Assert::same($attempts, count($em->getRepository(LoginAttempt::class)->findAll()));
});


test('zaznamy jine identity pod sdilenym kontaktem zustanou, zaznamy bez vlastnika se smazou', function () use ($entityDirs) {
	[$em, $jan, $eva] = database($entityDirs);
	$tokens = new OnetimeTokenService($em);
	$validUntil = new DateTimeImmutable('+1 hour');
	$shared = '+420777000009';

	$evaToken = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, $eva, identifier: $shared, length: 4, checkLimit: false);
	$tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: $shared, length: 4, checkLimit: false);

	$meta = $em->getClassMetadata(AuthLog::class);
	foreach ([(string) $eva->getId(), null] as $objectId) {
		$em->getConnection()->insert($meta->getTableName(), [
			$meta->getColumnName('type') => 'login',
			$meta->getColumnName('identity') => $shared,
			$meta->getColumnName('objectClass') => $objectId !== null ? TestOtpUser::class : null,
			$meta->getColumnName('objectId') => $objectId,
			$meta->getColumnName('createdAt') => '2026-01-01 00:00:00',
		]);
	}

	authenticator($em)->eraseIdentityData($em->find(TestOtpUser::class, $jan->getId()), [$shared]);

	$em->clear();
	Assert::same([$eva->getId()], array_map(fn(OnetimeToken $t) => $t->getObjectId(), $em->getRepository(OnetimeToken::class)->findBy(['identifier' => $shared])));
	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $evaToken, $shared, markAsUsed: false));
	Assert::same([(string) $eva->getId()], array_map(fn(AuthLog $l) => $l->getObjectId(), $em->getRepository(AuthLog::class)->findBy(['identity' => $shared])));
});
