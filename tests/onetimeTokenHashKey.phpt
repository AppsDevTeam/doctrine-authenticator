<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\LoginAttempt;
use ADT\DoctrineAuthenticator\OTP\OnetimeToken;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenService;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenTypeEnum;
use ADT\DoctrineAuthenticator\Tests\Entity\TestOtpUser;
use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use ADT\DoctrineAuthenticator\Tests\TestOnetimeTokenAuthenticator;
use Nette\Security\AuthenticationException;
use Tester\Assert;

/**
 * Tokeny hashované tajným klíčem (HMAC). Krátký kód má tak málo kombinací, že jeho prostý sha256
 * z úniku databáze nebo zálohy jde dopočítat zkoušením všech; bez klíče, který v databázi není, ne.
 */

require __DIR__ . '/bootstrap.php';

const HASH_KEY = 'test-hash-key-0123456789abcdef-0123456789';

$dbFile = tempnam(sys_get_temp_dir(), 'hmac') . '.sqlite';
register_shutdown_function(fn() => @unlink($dbFile));

$em = TestAuthenticator::createEntityManagerOn($dbFile, [__DIR__ . '/Fixtures/Entity']);
$user = new TestOtpUser('jan@example.com');
$em->persist($user);
$em->flush();

$validUntil = new DateTimeImmutable('+1 hour');

function keyed(Doctrine\ORM\EntityManagerInterface $em, string $key = HASH_KEY): OnetimeTokenService
{
	$tokens = new OnetimeTokenService($em);
	$tokens->setHashKey($key);
	return $tokens;
}

function storedHash(Doctrine\ORM\EntityManagerInterface $em): string
{
	$em->clear();
	$rows = $em->getRepository(OnetimeToken::class)->findBy([], ['id' => 'DESC'], 1);
	return $rows[0]->getToken();
}


test('bez klice se token uklada jako sha256 jako dosud', function () use ($em, $validUntil) {
	$tokens = new OnetimeTokenService($em);
	$code = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000001', length: 4, checkLimit: false);

	Assert::same(hash('sha256', $code), storedHash($em));
	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, '+420777000001', markAsUsed: false));
});


test('s klicem se token uklada jako HMAC, ne jako sha256', function () use ($em, $validUntil) {
	$tokens = keyed($em);
	$code = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000002', length: 4, checkLimit: false);

	Assert::same(hash_hmac('sha256', $code, HASH_KEY), storedHash($em));
	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, '+420777000002', markAsUsed: false));
});


test('token vydany pred zapnutim klice plati do expirace i po nem', function () use ($em, $validUntil) {
	$code = new OnetimeTokenService($em)->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000003', length: 4, checkLimit: false);

	Assert::notNull(keyed($em)->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, '+420777000003'));
	// a spotřebuje se jako každý jiný
	Assert::null(keyed($em)->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, '+420777000003'));
});


test('token vydany s klicem bez nej ani s jinym klicem neplati', function () use ($em, $validUntil) {
	$code = keyed($em)->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000004', length: 4, checkLimit: false);

	Assert::null(new OnetimeTokenService($em)->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, '+420777000004', markAsUsed: false));
	Assert::null(keyed($em, str_repeat('x', 32))->findToken(OnetimeTokenTypeEnum::VERIFICATION, $code, '+420777000004', markAsUsed: false));
});


test('kratky nebo prazdny klic se odmitne', function () use ($em) {
	Assert::exception(fn() => keyed($em, ''), InvalidArgumentException::class);
	Assert::exception(fn() => keyed($em, str_repeat('x', 31)), InvalidArgumentException::class);
	Assert::noError(fn() => new OnetimeTokenService($em)->setHashKey(null));
});


test('klic ani token nejsou v argumentech stack trace (bluescreen Tracy)', function () use ($em) {
	ini_set('zend.exception_ignore_args', '0');
	$key = 'kratky-tajny-klic';
	$e = Assert::exception(fn() => new OnetimeTokenService($em)->setHashKey($key), InvalidArgumentException::class);
	Assert::type(SensitiveParameterValue::class, $e->getTrace()[0]['args'][0]);

	foreach ([
		[OnetimeTokenService::class, 'setHashKey', 0],
		[OnetimeTokenService::class, 'hashToken', 0],
		[OnetimeTokenService::class, 'findToken', 1],
		[TestOnetimeTokenAuthenticator::class, 'authenticate', 0],
		[TestOnetimeTokenAuthenticator::class, 'authenticate', 1],
		[TestOnetimeTokenAuthenticator::class, 'verifyCredentials', 0],
		[TestOnetimeTokenAuthenticator::class, 'verifyCredentials', 1],
		[TestOnetimeTokenAuthenticator::class, 'verifyToken', 1],
		[TestOnetimeTokenAuthenticator::class, 'hashOnetimeToken', 0],
	] as [$class, $method, $position]) {
		$parameter = new ReflectionMethod($class, $method)->getParameters()[$position];
		Assert::count(1, $parameter->getAttributes(SensitiveParameter::class), "$method(\$" . $parameter->getName() . ')');
	}
});


test('prihlaseni tokenem s klicem, do login_attempt jde HMAC tokenu', function () use ($em, $user, $validUntil) {
	$tokens = keyed($em);
	$authenticator = new TestOnetimeTokenAuthenticator($em, $tokens);
	$authenticator->setLoginAttemptProtection(5);

	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $user, checkLimit: false);
	Assert::same($user->getId(), $authenticator->authenticate($token)->getId());

	Assert::exception(fn() => $authenticator->authenticate('NEPLATNY-TOKEN'), AuthenticationException::class);
	$usernames = array_map(fn(LoginAttempt $attempt) => $attempt->getUsername(), $em->getRepository(LoginAttempt::class)->findAll());
	Assert::contains('token:' . hash_hmac('sha256', 'NEPLATNY-TOKEN', HASH_KEY), $usernames);
	Assert::notContains('token:' . hash('sha256', 'NEPLATNY-TOKEN'), $usernames);
});


test('token jako heslo s klicem prihlasi vlastnika', function () use ($em, $user, $validUntil) {
	$tokens = keyed($em);
	$token = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $user, checkLimit: false);

	Assert::same($user->getId(), new TestOnetimeTokenAuthenticator($em, $tokens)->authenticate('jan@example.com', $token)->getId());
});
