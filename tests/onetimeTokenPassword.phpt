<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\OTP\OnetimeToken;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenService;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenTypeEnum;
use ADT\DoctrineAuthenticator\Tests\Entity\TestOtpUser;
use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use ADT\DoctrineAuthenticator\Tests\TestOnetimeTokenAuthenticator;
use Nette\Security\AuthenticationException;
use Nette\Security\Passwords;
use Tester\Assert;

/**
 * Jednorazovy token v poli heslo prihlasi jen identitu, ktere patri.
 *
 * findToken() s identifikatorem najde i tokeny bez identifikatoru (pozvanka, obnova hesla,
 * "prihlasit se jako"). Bez kontroly vlastnika tak token kohokoli, treba z vlastni registrace,
 * fungoval jako heslo k libovolnemu e-mailu.
 */

require __DIR__ . '/bootstrap.php';

$dbFile = tempnam(sys_get_temp_dir(), 'otp') . '.sqlite';
register_shutdown_function(fn() => @unlink($dbFile));

$em = TestAuthenticator::createEntityManagerOn($dbFile, [__DIR__ . '/Fixtures/Entity']);
$attacker = new TestOtpUser('attacker@example.com', new Passwords()->hash('attacker-password'));
$victim = new TestOtpUser('victim@example.com', new Passwords()->hash('victim-password'));
$em->persist($attacker);
$em->persist($victim);
$em->flush();

$tokens = new OnetimeTokenService($em);
$authenticator = new TestOnetimeTokenAuthenticator($em);
$validUntil = new DateTimeImmutable('+1 hour');

test('heslo prihlasi svou identitu bez tokenu', function () use ($authenticator, $victim) {
	$identity = $authenticator->authenticate('victim@example.com', 'victim-password');

	Assert::same($victim, $identity);
	Assert::null($identity->getOnetimeToken());
});

test('token bez identifikatoru nefunguje jako heslo k cizimu e-mailu', function () use ($authenticator, $tokens, $attacker, $validUntil) {
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $attacker, checkLimit: false);

	Assert::exception(
		fn() => $authenticator->authenticate('victim@example.com', $token),
		AuthenticationException::class,
	);
});

test('token s identifikatorem ciziho e-mailu nefunguje jako heslo k cizimu e-mailu', function () use ($authenticator, $tokens, $attacker, $validUntil) {
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $attacker, identifier: 'victim@example.com', checkLimit: false);

	Assert::exception(
		fn() => $authenticator->authenticate('victim@example.com', $token),
		AuthenticationException::class,
	);
});

test('vlastni token funguje jako heslo', function () use ($authenticator, $tokens, $victim, $validUntil) {
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $victim, identifier: 'victim@example.com', checkLimit: false);

	$identity = $authenticator->authenticate('victim@example.com', $token);

	Assert::same($victim, $identity);
	Assert::same($victim->getId(), $identity->getOnetimeToken()?->getObjectId());
});

test('token bez vlastnika s identifikatorem funguje jako heslo k tomu identifikatoru', function () use ($authenticator, $tokens, $victim, $validUntil) {
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, identifier: 'victim@example.com', checkLimit: false);

	Assert::same($victim, $authenticator->authenticate('victim@example.com', $token));
});

test('token bez vlastnika i identifikatoru nefunguje jako heslo', function () use ($authenticator, $tokens, $validUntil) {
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, checkLimit: false);

	Assert::exception(
		fn() => $authenticator->authenticate('victim@example.com', $token),
		AuthenticationException::class,
	);
});

test('token ulozeny z Doctrine proxy funguje jako heslo vlastnika, ne ciziho e-mailu', function () use ($authenticator, $tokens, $em, $victim, $validUntil) {
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $victim, checkLimit: false);
	$metadata = $em->getClassMetadata(OnetimeToken::class);
	$em->getConnection()->executeStatement(
		sprintf('UPDATE %s SET %s = ? WHERE %s = ?', $metadata->getTableName(), $metadata->getColumnName('objectClass'), $metadata->getColumnName('token')),
		['Proxies\\__CG__\\' . TestOtpUser::class, hash('sha256', $token)],
	);
	$em->clear();

	Assert::exception(
		fn() => $authenticator->authenticate('attacker@example.com', $token),
		AuthenticationException::class,
	);
	Assert::same($victim->getId(), $authenticator->authenticate('victim@example.com', $token)->getId());
});

test('token z odkazu prihlasi svou identitu', function () use ($authenticator, $tokens, $attacker, $validUntil) {
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $attacker, checkLimit: false);

	Assert::same($attacker->getId(), $authenticator->authenticate($token)->getId());
});

test('neexistujici ucet a ucet bez hesla overuji heslo stejne dlouho jako existujici', function () use ($authenticator, $em) {
	// Bez overeni hashe by odpoved prisla o stovky ms driv a prozradila, ktere ucty existuji.
	// Meri se cena hashe, ne cas - ten by na zatizenem stroji kolisal.
	$em->persist(new TestOtpUser('no-password@example.com'));
	$em->flush();
	$defaultCost = password_get_info(password_hash('x', PASSWORD_DEFAULT));

	foreach (['nobody@example.com', 'no-password@example.com', 'victim@example.com'] as $email) {
		$authenticator->verifiedHashes = [];

		Assert::exception(
			fn() => $authenticator->authenticate($email, 'wrong-password'),
			AuthenticationException::class,
		);
		Assert::same([$defaultCost], array_map(password_get_info(...), array_values(array_filter($authenticator->verifiedHashes))), $email);
	}
});


function storedPassword(Doctrine\ORM\EntityManagerInterface $em, string $email): string
{
	return $em->getConnection()->fetchOne('SELECT password FROM test_otp_user WHERE email = ?', [$email]);
}


test('hash s nizsim costem se po prihlaseni heslem nahradi, bez udalosti entity', function () use ($authenticator, $em) {
	$oldHash = password_hash('old-password', PASSWORD_BCRYPT, ['cost' => 10]);
	$em->persist(new TestOtpUser('old@example.com', $oldHash));
	$em->flush();

	Assert::exception(fn() => $authenticator->authenticate('old@example.com', 'wrong'), AuthenticationException::class);
	Assert::same($oldHash, storedPassword($em, 'old@example.com'));

	$identity = $authenticator->authenticate('old@example.com', 'old-password');

	$newHash = storedPassword($em, 'old@example.com');
	Assert::same(PASSWORD_BCRYPT_DEFAULT_COST, password_get_info($newHash)['options']['cost']);
	Assert::true(password_verify('old-password', $newHash));
	Assert::same($newHash, $identity->getPassword());
	$em->getUnitOfWork()->computeChangeSets();
	Assert::same([], $em->getUnitOfWork()->getEntityChangeSet($identity), 'flush nema hlasit zmenu hesla');

	$authenticator->authenticate('old@example.com', 'old-password');
	Assert::same($newHash, storedPassword($em, 'old@example.com'), 'aktualni hash uz se nemeni');
});

test('hash se nenahradi po prihlaseni tokenem ani univerzalnim heslem', function () use ($authenticator, $tokens, $em, $validUntil) {
	$oldHash = password_hash('old-password', PASSWORD_BCRYPT, ['cost' => 10]);
	$user = new TestOtpUser('keep@example.com', $oldHash);
	$em->persist($user);
	$em->flush();

	$authenticator->authenticate('keep@example.com', $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $user, checkLimit: false));
	Assert::same($oldHash, storedPassword($em, 'keep@example.com'));

	$authenticator->universalPassword = 'universal';
	$authenticator->authenticate('keep@example.com', 'universal');
	$authenticator->universalPassword = null;
	Assert::same($oldHash, storedPassword($em, 'keep@example.com'));
});

test('heslo zmenene behem prihlaseni se neprepise a silnejsi hash zustane', function () use ($authenticator, $em) {
	$em->persist(new TestOtpUser('race@example.com', password_hash('old-password', PASSWORD_BCRYPT, ['cost' => 10])));
	$em->persist(new TestOtpUser('strong@example.com', $strongHash = password_hash('strong', PASSWORD_BCRYPT, ['cost' => 13])));
	$em->flush();

	// Entita v pameti ma stary hash, v databazi uz je nove heslo
	$changed = password_hash('changed', PASSWORD_DEFAULT);
	$em->getConnection()->update('test_otp_user', ['password' => $changed], ['email' => 'race@example.com']);
	$authenticator->authenticate('race@example.com', 'old-password');
	Assert::same($changed, storedPassword($em, 'race@example.com'));

	$authenticator->authenticate('strong@example.com', 'strong');
	Assert::same($strongHash, storedPassword($em, 'strong@example.com'));
});
