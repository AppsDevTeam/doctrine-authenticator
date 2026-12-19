<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\OTP\OnetimeTokenService;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenTypeEnum;
use ADT\DoctrineAuthenticator\OTP\TooManyTokenAttemptsException;
use ADT\DoctrineAuthenticator\Tests\Entity\TestOtpUser;
use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use ADT\DoctrineAuthenticator\Tests\TestOnetimeTokenAuthenticator;
use ADT\DoctrineAuthenticator\TooManyLoginAttemptsException;
use Nette\Security\Passwords;
use Tester\Assert;

/**
 * Kod poslany na kontakt (overeni e-mailu nebo telefonu, prihlaseni kodem).
 *
 * - Kod vazany na identifikator plati jen pro tentyz. MySQL kolace ignoruje diakritiku, takze kod
 *   poslany na "gmáil.com" by jinak dokazoval "gmail.com" a prihlasil k cizimu uctu.
 * - Pocet kodu na jeden kontakt jde omezit - limit na IP blokuje vsechny, kdyz aplikace za proxy
 *   vidi jednu adresu.
 * - Overeni kodu mimo prihlaseni pocita stejna brzda jako prihlaseni, jinak by mel kratky kod
 *   vedle prihlaseni druhy rozpocet na hadani.
 */

require __DIR__ . '/bootstrap.php';

const MAX_ATTEMPTS = 3;

/** @return array{OnetimeTokenService, TestOnetimeTokenAuthenticator} */
function services(): array
{
	// Kazdy test dostava cistou databazi - pokusy z predchoziho by mu ujidaly limit.
	$dbFile = tempnam(sys_get_temp_dir(), 'otpid') . '.sqlite';
	register_shutdown_function(fn() => @unlink($dbFile));

	$em = TestAuthenticator::createEntityManagerOn($dbFile, [__DIR__ . '/Fixtures/Entity']);
	$em->persist(new TestOtpUser('user@example.com', new Passwords()->hash('user-password')));
	$em->flush();

	$authenticator = new TestOnetimeTokenAuthenticator($em);
	$authenticator->setLoginAttemptProtection(MAX_ATTEMPTS, '-15 minutes');

	return [new OnetimeTokenService($em), $authenticator];
}

$validUntil = new DateTimeImmutable('+15 minutes');


test('identifikator se porovnava presne, jen velikost ASCII pismen se ignoruje', function () {
	Assert::true(OnetimeTokenService::isSameIdentifier('user@example.com', 'USER@Example.COM'));
	Assert::false(OnetimeTokenService::isSameIdentifier('user@gmail.com', 'user@gmáil.com'));
	Assert::false(OnetimeTokenService::isSameIdentifier('user@example.com', 'user@example.co'));
});


test('kod vazany na kontakt neplati pro jiny kontakt', function () use ($validUntil) {
	[$tokens] = services();
	$code = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'user@gmáil.com', length: 4, checkLimit: false);

	Assert::null($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, 'user@gmail.com', markAsUsed: false));
	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, 'user@gmáil.com', markAsUsed: false));
});


test('kod vazany na kontakt plati i pro jinak napsana velka pismena', function () use ($validUntil) {
	// SQLite i PostgreSQL porovnavaji `=` s ohledem na velikost pismen, MySQL kolace *_ci ne
	[$tokens] = services();
	$code = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'User@Example.com', length: 4, checkLimit: false);

	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, 'user@example.COM', markAsUsed: false));
});


test('limit kodu na kontakt pocita i jinak napsana velka pismena', function () use ($validUntil) {
	[$tokens] = services();
	$tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'user@example.com', length: 4, checkLimit: false, maxPerIdentifier: 2);
	$tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'USER@example.com', length: 4, checkLimit: false, maxPerIdentifier: 2);

	Assert::exception(
		fn() => $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'User@Example.com', length: 4, checkLimit: false, maxPerIdentifier: 2),
		TooManyTokenAttemptsException::class,
	);
});


test('limit kodu na kontakt pocita i pouzite a jiny kontakt ma vlastni', function () use ($validUntil) {
	[$tokens] = services();
	for ($i = 0; $i < 3; $i++) {
		$code = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000001', length: 4, checkLimit: false, maxPerIdentifier: 3);
		$tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, '+420777000001');
	}

	Assert::exception(
		fn() => $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000001', length: 4, checkLimit: false, maxPerIdentifier: 3),
		TooManyTokenAttemptsException::class,
	);
	Assert::type('string', $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000002', length: 4, checkLimit: false, maxPerIdentifier: 3));
});


test('overeni kodu ho spotrebuje', function () use ($validUntil) {
	[$tokens, $authenticator] = services();
	$code = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'new@example.com', length: 4, checkLimit: false);

	Assert::notNull($authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $code, 'new@example.com'));
	Assert::null($authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $code, 'new@example.com'));
});


test('kod bez identifikatoru kontakt nedokazuje', function () use ($validUntil) {
	[$tokens, $authenticator] = services();
	$code = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, length: 4, checkLimit: false);

	Assert::null($authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $code, 'new@example.com'));
	// a jako nepouzity zustal
	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, markAsUsed: false));
});


test('spatne kody pri overeni zablokuji overeni i prihlaseni stejneho kontaktu', function () use ($validUntil) {
	[$tokens, $authenticator] = services();
	$code = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'user@example.com', length: 4, checkLimit: false);

	for ($i = 0; $i < MAX_ATTEMPTS; $i++) {
		Assert::null($authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, 'XXXX', 'user@example.com'));
	}

	Assert::exception(
		fn() => $authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $code, 'user@example.com'),
		TooManyLoginAttemptsException::class,
	);
	Assert::exception(
		fn() => $authenticator->authenticate('user@example.com', 'user-password'),
		TooManyLoginAttemptsException::class,
	);
});
