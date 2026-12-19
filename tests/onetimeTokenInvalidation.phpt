<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\OTP\OnetimeToken;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenService;
use ADT\DoctrineAuthenticator\OTP\OnetimeTokenTypeEnum;
use ADT\DoctrineAuthenticator\OTP\SecurityUser;
use ADT\DoctrineAuthenticator\Tests\Entity\TestOtpUser;
use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use ADT\DoctrineAuthenticator\Tests\TestOnetimeTokenAuthenticator;
use ADT\DoctrineAuthenticator\Tests\TestUserStorage;
use Doctrine\ORM\EntityManagerInterface;
use Nette\Security\AuthenticationException;
use Tester\Assert;

/**
 * Po přihlášení nebo ověření kontaktu tokenem ostatní tokeny stejného příjemce neplatí, když to
 * zapne setInvalidateOtherTokensCallback() (výchozí stav vypnuto), volitelně neplatí ani starší
 * tokeny po vydání nového (saveToken invalidatePrevious) - s krátkým kódem je každý současně platný
 * token další šance pro každý pokus.
 */

require __DIR__ . '/bootstrap.php';

$dbFile = tempnam(sys_get_temp_dir(), 'inv') . '.sqlite';
register_shutdown_function(fn() => @unlink($dbFile));

$em = TestAuthenticator::createEntityManagerOn($dbFile, [__DIR__ . '/Fixtures/Entity']);
$jan = new TestOtpUser('jan@example.com');
$eva = new TestOtpUser('eva@example.com');
$em->persist($jan);
$em->persist($eva);
$em->flush();

function invalidatingTokens(EntityManagerInterface $em): OnetimeTokenService
{
	$tokens = new OnetimeTokenService($em);
	$tokens->setInvalidateOtherTokensCallback(fn(OnetimeToken $token) => true);
	return $tokens;
}

$tokens = invalidatingTokens($em);
$validUntil = new DateTimeImmutable('+1 hour');

function isValid(OnetimeTokenService $tokens, string $token, ?string $identifier = null): bool
{
	return $tokens->findToken(OnetimeTokenTypeEnum::LOGIN, $token, $identifier, markAsUsed: false) !== null;
}


test('po prihlaseni tokenem neplati ostatni tokeny stejne identity', function () use ($em, $tokens, $jan, $eva, $validUntil) {
	$prvni = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $jan, checkLimit: false);
	$druhy = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $jan, checkLimit: false);
	$cizi = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $eva, checkLimit: false);

	$authenticator = new TestOnetimeTokenAuthenticator($em, $tokens);
	$securityUser = new SecurityUser($em, new TestUserStorage(), $authenticator);
	$securityUser->login($authenticator->authenticate($druhy));

	Assert::true($securityUser->isLoggedIn());
	Assert::false(isValid($tokens, $prvni));
	Assert::true(isValid($tokens, $cizi));
});


test('po overeni kontaktu neplati ostatni kody poslane na stejny kontakt', function () use ($em, $tokens, $validUntil) {
	$prvni = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000001', length: 4, checkLimit: false);
	$druhy = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000001', length: 4, checkLimit: false);
	$jinyKontakt = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000002', length: 4, checkLimit: false);

	$authenticator = new TestOnetimeTokenAuthenticator($em, $tokens);
	Assert::notNull($authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $druhy, '+420777000001'));

	Assert::null($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $prvni, '+420777000001', markAsUsed: false));
	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $jinyKontakt, '+420777000002', markAsUsed: false));
});


test('po overeni kontaktu neplati ani kody poslane na jinak napsana velka pismena', function () use ($em, $tokens, $validUntil) {
	$prvni = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'Petr@Example.com', length: 4, checkLimit: false);
	$druhy = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'petr@example.com', length: 4, checkLimit: false);

	$authenticator = new TestOnetimeTokenAuthenticator($em, $tokens);
	Assert::notNull($authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $druhy, 'petr@example.com'));

	Assert::null($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $prvni, 'Petr@Example.com', markAsUsed: false));
});


test('overeni bez spotrebovani tokenu ostatni nezneplatni', function () use ($em, $tokens, $validUntil) {
	$prvni = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000003', length: 4, checkLimit: false);
	$druhy = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000003', length: 4, checkLimit: false);

	$authenticator = new TestOnetimeTokenAuthenticator($em, $tokens);
	Assert::notNull($authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $druhy, '+420777000003', markAsUsed: false));

	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $prvni, '+420777000003', markAsUsed: false));
});


test('novy token s invalidatePrevious zneplatni predchozi, bez nej plati oba', function () use ($tokens, $eva, $validUntil) {
	$a = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $eva, identifier: 'eva@example.com', checkLimit: false);
	$b = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $eva, identifier: 'eva@example.com', checkLimit: false);
	Assert::true(isValid($tokens, $a, 'eva@example.com'));
	Assert::true(isValid($tokens, $b, 'eva@example.com'));

	$c = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $eva, identifier: 'eva@example.com', checkLimit: false, invalidatePrevious: true);

	Assert::false(isValid($tokens, $a, 'eva@example.com'));
	Assert::false(isValid($tokens, $b, 'eva@example.com'));
	Assert::true(isValid($tokens, $c, 'eva@example.com'));
});


test('token bez identifikatoru i vlastnika zustane platny', function () use ($tokens, $validUntil) {
	$volny = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, checkLimit: false);
	$tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, checkLimit: false, invalidatePrevious: true);

	Assert::true(isValid($tokens, $volny));
});


/**
 * SQLite porovnává binárně - sloupec identifier dostane kolaci, která jako MySQL ignoruje diakritiku
 * i velikost písmen, aby test ověřil, že se příjemce porovnává v PHP, ne v SQL.
 */
function emWithAccentInsensitiveIdentifier(): EntityManagerInterface
{
	$dbFile = tempnam(sys_get_temp_dir(), 'inv') . '.sqlite';
	register_shutdown_function(fn() => @unlink($dbFile));
	$em = TestAuthenticator::createEntityManagerOn($dbFile, [__DIR__ . '/Fixtures/Entity']);

	$fold = fn(string $value) => strtolower(strtr($value, ['á' => 'a', 'Á' => 'A']));
	$pdo = $em->getConnection()->getNativeConnection();
	$pdo->createCollation('ACCENT_CI', fn(string $a, string $b) => strcmp($fold($a), $fold($b)));

	$table = $em->getClassMetadata(OnetimeToken::class)->getTableName();
	$sql = $pdo->query("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = '$table'")->fetchColumn();
	$pdo->exec("DROP TABLE $table");
	$pdo->exec(str_replace('identifier VARCHAR(255) DEFAULT NULL', 'identifier VARCHAR(255) DEFAULT NULL COLLATE ACCENT_CI', $sql, $count));
	Assert::same(1, $count);

	return $em;
}


test('overeni kodu podobne vypadajiciho kontaktu nezneplatni kod obeti (kolace MySQL)', function () {
	if (getenv('DOCTRINE_AUTHENTICATOR_TEST_PGSQL')) {
		return; // vlastni kolace jde zalozit jen v SQLite
	}
	$em = emWithAccentInsensitiveIdentifier();
	$tokens = invalidatingTokens($em);
	$validUntil = new DateTimeImmutable('+1 hour');

	$obet = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'jan@gmail.com', length: 4, checkLimit: false);
	$jinaVelikost = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'JAN@gmail.com', length: 4, checkLimit: false);
	$utocnik = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'jan@gmáil.com', length: 4, checkLimit: false);

	// databáze identifikátory nerozliší - kandidáty vybere SQL všechny
	$table = $em->getClassMetadata(OnetimeToken::class)->getTableName();
	Assert::same(3, (int) $em->getConnection()->fetchOne("SELECT COUNT(*) FROM $table WHERE identifier = ?", ['jan@gmáil.com']));

	Assert::notNull(new TestOnetimeTokenAuthenticator($em, $tokens)->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $utocnik, 'jan@gmáil.com'));

	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $obet, 'jan@gmail.com', markAsUsed: false));
	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $jinaVelikost, 'JAN@gmail.com', markAsUsed: false));

	// stejný příjemce (liší se jen velikostí ASCII písmen) zneplatněný je
	Assert::notNull(new TestOnetimeTokenAuthenticator($em, $tokens)->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $obet, 'jan@gmail.com'));
	Assert::null($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $jinaVelikost, 'JAN@gmail.com', markAsUsed: false));
});


test('invalidatePrevious nezneplatni kod podobne vypadajiciho kontaktu (kolace MySQL)', function () {
	if (getenv('DOCTRINE_AUTHENTICATOR_TEST_PGSQL')) {
		return; // vlastni kolace jde zalozit jen v SQLite
	}
	$em = emWithAccentInsensitiveIdentifier();
	$tokens = invalidatingTokens($em);
	$validUntil = new DateTimeImmutable('+1 hour');

	$obet = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'jan@gmail.com', length: 4, checkLimit: false);
	$tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: 'jan@gmáil.com', length: 4, checkLimit: false, invalidatePrevious: true);

	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $obet, 'jan@gmail.com', markAsUsed: false));
});


test('token zneplatneny mezi overenim a dokoncenim prihlaseni neprihlasi', function () use ($em, $tokens, $jan, $validUntil) {
	$prvni = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $jan, checkLimit: false);
	$druhy = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $jan, checkLimit: false);

	$authenticator = new TestOnetimeTokenAuthenticator($em, $tokens);
	$identity = $authenticator->authenticate($prvni);

	// mezitím se jiný token příjemce použil a ostatní zneplatnil
	$tokens->invalidateOtherTokens($tokens->findToken(OnetimeTokenTypeEnum::LOGIN, $druhy));

	$securityUser = new SecurityUser($em, new TestUserStorage(), $authenticator);
	Assert::exception(fn() => $securityUser->login($identity), AuthenticationException::class);
	Assert::false($securityUser->isLoggedIn());
});


test('bez callbacku zustanou ostatni tokeny prijemce platne (vychozi stav)', function () use ($em, $jan, $validUntil) {
	$tokens = new OnetimeTokenService($em);
	$prvni = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $jan, checkLimit: false);
	$druhy = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $jan, checkLimit: false);
	$kod = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000009', length: 4, checkLimit: false);
	$dalsiKod = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000009', length: 4, checkLimit: false);

	$authenticator = new TestOnetimeTokenAuthenticator($em, $tokens);
	$securityUser = new SecurityUser($em, new TestUserStorage(), $authenticator);
	$securityUser->login($authenticator->authenticate($druhy));
	Assert::notNull($authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $kod, '+420777000009'));

	Assert::true($securityUser->isLoggedIn());
	Assert::true(isValid($tokens, $prvni));
	Assert::notNull($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $dalsiKod, '+420777000009', markAsUsed: false));
});


test('callback dostane pouzity token a muze zneplatneni odmitnout', function () use ($em, $jan, $eva, $validUntil) {
	$tokens = new OnetimeTokenService($em);
	$called = [];
	$tokens->setInvalidateOtherTokensCallback(function (OnetimeToken $token) use (&$called) {
		$called[] = $token->getType();
		return $token->getType() === OnetimeTokenTypeEnum::VERIFICATION->value;
	});

	$prvni = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $eva, checkLimit: false);
	$druhy = $tokens->saveToken(OnetimeTokenTypeEnum::LOGIN, $validUntil, $eva, checkLimit: false);
	$kod = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000010', length: 4, checkLimit: false);
	$dalsiKod = $tokens->saveToken(OnetimeTokenTypeEnum::VERIFICATION, $validUntil, identifier: '+420777000010', length: 4, checkLimit: false);

	$authenticator = new TestOnetimeTokenAuthenticator($em, $tokens);
	new SecurityUser($em, new TestUserStorage(), $authenticator)->login($authenticator->authenticate($druhy));
	$authenticator->verifyToken(OnetimeTokenTypeEnum::VERIFICATION, $kod, '+420777000010');

	Assert::same([OnetimeTokenTypeEnum::LOGIN->value, OnetimeTokenTypeEnum::VERIFICATION->value], $called);
	Assert::true(isValid($tokens, $prvni));
	Assert::null($tokens->findToken(OnetimeTokenTypeEnum::VERIFICATION, $dalsiKod, '+420777000010', markAsUsed: false));
});
