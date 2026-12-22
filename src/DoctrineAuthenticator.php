<?php

namespace ADT\DoctrineAuthenticator;

use Closure;
use DateTime;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Types\Types;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Exception\ORMException;
use Doctrine\ORM\NonUniqueResultException;
use Doctrine\ORM\OptimisticLockException;
use Doctrine\ORM\QueryBuilder;
use Doctrine\ORM\Mapping\MappingException as OrmMappingException;
use Doctrine\Persistence\Mapping\MappingException;
use Exception;
use InvalidArgumentException;
use Nette\Http\Request;
use Nette\Security\AuthenticationException;
use Nette\Security\Authenticator;
use Nette\Security\IdentityHandler;
use Nette\Security\IIdentity;
use Nette\Security\SimpleIdentity;
use Nette\Security\UserStorage;
use Nette\Utils\Json;
use Nette\Utils\JsonException;
use Nette\Utils\Arrays;
use Nette\Utils\Random;
use DateTimeImmutable;
use DateTimeZone;

/**
 * Hooks receive the project's identity class - the project's authenticator names it with `@extends`, see README.
 *
 * @template TIdentity of IIdentity
 */
abstract class DoctrineAuthenticator implements Authenticator, IdentityHandler
{
	/** typy udalosti pro $onAuthEvent */
	/** Seconds - a valid token moves its expiration only when it would move by at least this much */
	public const TOKEN_REFRESH_INTERVAL = 60;

	public const TYPE_LOGIN = 'login';
	public const TYPE_LOGIN_FAILED = 'login_failed';
	public const TYPE_LOGIN_BLOCKED = 'login_blocked';
	public const TYPE_LOGOUT = 'logout';
	public const TYPE_FRAUD_DETECTED = 'fraud_detected';
	public const TYPE_INVALID_TOKEN = 'invalid_token';
	public const TYPE_ACCOUNT_LOCKED = 'account_locked';
	public const TYPE_ACCOUNT_UNLOCKED = 'account_unlocked';

	/** delky ovlada utocnik - zkracuje se pred vyvolanim udalosti */
	public const IDENTITY_MAX_LENGTH = 255;
	public const USER_AGENT_MAX_LENGTH = 500;
	public const REASON_MAX_LENGTH = 255;

	private const int ERASE_BATCH_SIZE = 1000;

	private string $expiration;
	private UserStorage $cookieStorage;
	private Request $httpRequest;

	private EntityManagerInterface $em;
	private EntityManagerInterface $internalEm;

	private StorageEntity $storageEntity;
	
	private bool $fraudDetection = true;

	private bool $authLog = false;

	/**
	 * Nastala autentizacni udalost. Knihovna sama nerozhoduje, co se s ni
	 * stane - jen ji ohlasi; co s tim (audit, notifikace, metrika) urcuje
	 * projekt tim, co si sem zaregistruje:
	 *
	 *   security.authenticator:
	 *       setup:
	 *           - '$onAuthEvent[]' = [@nejakySubscriber, authEvent]
	 *
	 * Jeden event pro vsechny typy, ne pole per typ: vsech osm udalosti
	 * (TYPE_*) nese TENTYZ tvar dat, takze samostatne eventy by mely shodnou
	 * signaturu. Navic by kolidovaly s existujicimi $onInvalidToken
	 * a $onFraudDetection, ktere znamenaji neco jineho - jsou to zasahy do
	 * prubehu, ne oznameni.
	 *
	 * Callback dostane jen skalary a pole:
	 *
	 *   function (
	 *       string $type,               // TYPE_* konstanta
	 *       ?string $identity,          // prihlasovaci jmeno, pod kterym se to stalo
	 *       ?string $objectClass,       // trida identity
	 *       ?string $objectId,          // id identity
	 *       ?int $storageEntityId,      // id session - koreluje udalosti jedne session
	 *       ?string $context,
	 *       ?string $reason,            // duvod zamitnuti
	 *       ?array $metadata,
	 *   ): void
	 *
	 * @var array<callable(string, ?string, ?string, ?string, ?int, ?string, ?string, ?array): void>
	 */
	public array $onAuthEvent = [];

	/**
	 * A counted failed sign-in has just made the account-wide counter (all IPs,
	 * $maxAccountAttempts) reach its limit - once, not for every attempt refused after it,
	 * and not again within the same window unless the account was opened in the meantime by
	 * a successful sign-in or unlockAccount(). Meant for telling the account owner (someone is guessing their password,
	 * how to get back in). Not fired by the (IP, account) counter, which only stops the
	 * guessing address, nor by the spray counter.
	 *
	 * $status is the account-wide counter alone, independent of the address the attempt
	 * came from - blockedUntil is when the account opens again by itself.
	 *
	 * @var array<callable(string $username, LoginThrottleStatus $status, ?string $context): void>
	 */
	public array $onAccountLocked = [];

	/** Cesta k MaxMind GeoLite2/GeoIP2 Country .mmdb (country fraud detection) */
	private ?string $geoIpDbPath = null;
	private ?object $geoIpReader = null;

	/** Login name from the current authenticate() call, for the subsequent sleepIdentity() */
	private ?string $authLogIdentity = null;

	/** Closure(array $metadata): ?string - the trusted device identifier from authenticate() metadata */
	private ?Closure $trustedDeviceResolver = null;
	/** Hash of the device resolved in the current authenticate() call, for the throttling of the same request */
	private ?string $authDevice = null;

	/** Failed attempts allowed for one (IP, account) pair within the window */
	private int $maxLoginAttempts = 0;
	/** Failed attempts allowed for one account across ALL IPs within the window */
	private int $maxAccountLoginAttempts = 0;
	/** Distinct accounts one IP may fail on within the window (password spraying); 0 = off */
	private int $maxSprayedAccounts = 0;
	/** How much more a known-good (IP, account) pair may fail before being throttled */
	private int $trustedIpMultiplier = 4;
	/** How long a successful sign-in keeps its (IP, account) pair known-good */
	private string $trustedIpPeriod = '-30 days';
	private string $loginAttemptTimeout = '-15 minutes';

	protected ?Closure $onInvalidToken = null;
	protected ?Closure $onFraudDetection = null;
	private ?Closure $expirationCallback = null;

	private ?Closure $absoluteExpirationCallback = null;

	abstract protected function verifyCredentials(#[\SensitiveParameter] string $user, #[\SensitiveParameter] ?string $password = null, ?string $context = null, array $metadata = []): DoctrineAuthenticatorIdentity;

	/**
	 * @throws Exception
	 */
	public function __construct(
		?string $expiration,
		UserStorage $cookieStorage,
		EntityManagerInterface $em,
		Request $httpRequest
	) {
		$this->expiration = $expiration;
		$this->httpRequest = $httpRequest;
		$this->em = $em;

		$this->internalEm = $this->createEntityManager();

		$this->cookieStorage = $cookieStorage;
		$this->cookieStorage->setExpiration($expiration, false);
	}

	/**
	 * Nejdelší doba přihlášení od jeho vzniku bez ohledu na aktivitu - Closure(identity): ?string vrací
	 * relativní DateTime řetězec (např. '12 hours'), null = bez limitu, jen klouzavá expirace, kterou
	 * aktivita prodlužuje donekonečna. Per identita jako setExpirationCallback() - administrátor může mít
	 * kratší přihlášení než pokladna.
	 */
	public function setAbsoluteExpirationCallback(?Closure $callback): void
	{
		$this->absoluteExpirationCallback = $callback;
	}

	public function setFraudDetection(bool $fraudDetection): void
	{
		$this->fraudDetection = $fraudDetection;
	}

	/**
	 * Country-based fraud detection: a session whose IP moves to a different
	 * country is killed even when the User-Agent matches (an attacker who
	 * stole the token can trivially copy the UA, a foreign IP is harder).
	 * IP changes within one country stay allowed. Requires the geoip2/geoip2
	 * package and a MaxMind Country .mmdb file (see readme - geoipupdate).
	 * Fails open: an unresolvable IP or unreadable database never kills
	 * a session, it only disables this check.
	 */
	public function setCountryFraudDetection(?string $geoIpDbPath): void
	{
		if ($geoIpDbPath !== null && !class_exists(\GeoIp2\Database\Reader::class)) {
			throw new Exception('setCountryFraudDetection() requires the geoip2/geoip2 package: composer require geoip2/geoip2');
		}
		$this->geoIpDbPath = $geoIpDbPath;
		$this->geoIpReader = null;
	}


	/**
	 * Zapne zapis udalosti do vlastni tabulky auth_log.
	 *
	 * Je to PROVOZNI prehled - "kdo se kdy odkud prihlasil" pro podporu, urceny k tomu,
	 * aby byl videt z administrace. Auditni stopa to neni a nenahrazuje ji: ta ma byt
	 * mimo aplikaci, aby ji neprepsal nikdo, kdo se do aplikace dostane.
	 *
	 * Projekt, ktery si udalosti odchytava pres $onAuthEvent a uklada je jinam, muze mit
	 * oboji zaroven - jsou to dve kopie s jinou retenci a jinym okruhem ctenaru. Vedomy
	 * zamer, ne duplicita omylem.
	 */
	public function setAuthLog(bool $authLog): void
	{
		$this->authLog = $authLog;
	}


	public function setExpirationCallback(Closure $callback): void
	{
		$this->expirationCallback = $callback;
	}

	private function getExpiration(?DoctrineAuthenticatorIdentity $identity = null): string
	{
		if ($this->expirationCallback && $identity) {
			try {
				$result = ($this->expirationCallback)($identity);
				if ($result !== null) {
					return $result;
				}
			} catch (\Throwable) {
				// Fall back to default expiration
			}
		}
		return $this->expiration;
	}

	/**
	 * Throttling of failed sign-ins. Three independent counters over the same
	 * sliding window, because no single key covers both threat models:
	 *
	 *  - (IP, account)   $maxAttempts        - the everyday case. Narrower than a plain
	 *                                          per-IP counter on purpose: behind one NAT
	 *                                          (a venue full of terminals) a single
	 *                                          mistyped password must not lock out
	 *                                          everybody else sharing that address.
	 *  - account         $maxAccountAttempts - IP-independent, so rotating source
	 *                                          addresses no longer buys a fresh budget
	 *                                          against the same account (CWE-307).
	 *  - IP              $maxSprayedAccounts - distinct accounts failed on from one
	 *                                          address; catches password spraying, which
	 *                                          the two counters above never see. The
	 *                                          budget grows by the number of accounts the
	 *                                          address is already known to serve, so
	 *                                          a shared outbound IP does not need to be
	 *                                          whitelisted by hand.
	 *
	 * The account-wide counter is what makes a targeted lockout DoS possible, so it is
	 * deliberately blunted: it never applies to an address - or a trusted device, see
	 * setTrustedDeviceResolver() - that has successfully signed that account in within
	 * $trustedIpPeriod, and the (IP, account) budget for such a pair is multiplied by
	 * $trustedIpMultiplier. A legitimate user on a machine they have used before therefore
	 * keeps getting in while an attacker elsewhere is stopped.
	 * Nothing here locks an account persistently - every counter is a sliding window.
	 *
	 * @param int $maxAttempts failed attempts per (IP, account); 0 disables throttling entirely
	 * @param string $timeout sliding window, as a relative DateTime string
	 * @param int|null $maxAccountAttempts per account across all IPs; defaults to 2x $maxAttempts
	 * @param int|null $maxSprayedAccounts distinct accounts per IP, on top of the accounts
	 *                 the address is already known to serve; null/0 disables the check
	 */
	public function setLoginAttemptProtection(
		int $maxAttempts,
		string $timeout = '-15 minutes',
		?int $maxAccountAttempts = null,
		?int $maxSprayedAccounts = null,
		int $trustedIpMultiplier = 4,
		string $trustedIpPeriod = '-30 days',
	): void
	{
		$this->maxLoginAttempts = $maxAttempts;
		$this->loginAttemptTimeout = $timeout;
		$this->maxAccountLoginAttempts = $maxAccountAttempts ?? $maxAttempts * 2;
		$this->maxSprayedAccounts = $maxSprayedAccounts ?? 0;
		$this->trustedIpMultiplier = max(1, $trustedIpMultiplier);
		$this->trustedIpPeriod = $trustedIpPeriod;
	}

	/**
	 * Known-good devices next to known-good addresses: a device on mobile data changes its IP
	 * all the time, so the address alone never becomes trusted for it. The resolver gets the
	 * $metadata passed to authenticate() and returns the device identifier, or null when the
	 * sign-in does not come from a device it knows; a successful sign-in then marks
	 * (device, account) known-good the same way as (IP, account).
	 *
	 * The identifier must be a long random secret the device keeps (like a remember-me token),
	 * never a serial number or anything else guessable: claiming a trusted device skips the
	 * account-wide counter, from any address. Only its SHA-256 is stored - authenticate() drops the
	 * identifier from the metadata kept with the session and in the auth log.
	 *
	 * @param (Closure(array $metadata): ?string)|null $resolver null turns trusted devices off (default)
	 */
	public function setTrustedDeviceResolver(?Closure $resolver): void
	{
		$this->trustedDeviceResolver = $resolver;
	}

	/** The trusted device identifier in the metadata - the secret itself, null without one. */
	private function resolveTrustedDevice(array $metadata): ?string
	{
		if ($this->trustedDeviceResolver === null) {
			return null;
		}

		$deviceId = ($this->trustedDeviceResolver)($metadata);

		return $deviceId !== '' ? $deviceId : null;
	}

	/** By value, not by key - which key the identifier is under only the project's resolver knows. */
	private function withoutDeviceId(array $metadata, #[\SensitiveParameter] string $deviceId): array
	{
		foreach ($metadata as $key => $value) {
			if (is_array($value)) {
				$metadata[$key] = $this->withoutDeviceId($value, $deviceId);
			} elseif ($value === $deviceId) {
				unset($metadata[$key]);
			}
		}

		return $metadata;
	}

	/**
	 * @param DoctrineAuthenticatorIdentity $identity
	 * @throws Exception|ORMException
	 */
	public function sleepIdentity(IIdentity $identity): IIdentity
	{
		do {
			$token = Random::generate(32);

			$storageEntity = new StorageEntity($identity->getAuthObjectId(), $token);
			$storageEntity
				->setValidUntil(new DateTimeImmutable('+' . $this->getExpiration($identity)))
				->setIp($this->httpRequest->getRemoteAddress())
				->setUserAgent($this->httpRequest->getHeader('User-Agent'))
				->setContext($identity->getContext())
				->setObjectClass(get_class($identity))
				->setMetadata($identity->getAuthMetadata());

			$this->internalEm->persist($storageEntity);
			$connection = $this->internalEm->getConnection();
			try {
				// Udalost se vola ve stejne transakci jako vznik session -
				// posluchac, ktery chce audit atomicky s prihlasenim, ho tak ma
				$connection->beginTransaction();
				$this->internalEm->flush();
				$this->dispatchAuthEvent(
					self::TYPE_LOGIN,
					identity: $this->authLogIdentity,
					objectClass: get_class($identity),
					objectId: (string) $identity->getAuthObjectId(),
					storageEntityId: $storageEntity->getId(),
					context: $identity->getContext(),
					metadata: $identity->getAuthMetadata() ?: null,
				);
				$connection->commit();
				break;
			} catch (UniqueConstraintViolationException) {
				if ($connection->isTransactionActive()) {
					$connection->rollBack();
				}
				$this->internalEm = $this->createEntityManager();
			}
		} while (true);

		$identity->setAuthToken($token);

		$this->storageEntity = $storageEntity;

		return new SimpleIdentity($token);
	}

	/**
	 * @throws OptimisticLockException
	 * @throws ORMException
	 * @throws NonUniqueResultException
	 * @throws Exception
	 */
	public function wakeupIdentity(IIdentity $identity): ?IIdentity
	{
		$token = $identity->getId();

		/** @var StorageEntity $storageEntity */
		if (!$storageEntity = $this->findSession($token)) {
			if (!headers_sent()) {
				$this->cookieStorage->clearAuthentication(true);
			}
			if ($this->onInvalidToken) {
				($this->onInvalidToken)($token);
			}
			// sha256 tokenu = hodnota sloupce session.token -> dohledatelna korelace
			$this->dispatchAuthEvent(self::TYPE_INVALID_TOKEN, metadata: ['token' => hash('sha256', $token)]);
			return null;
		}

		if ($storageEntity->getValidUntil() < new DateTime()) {
			if (!headers_sent()) {
				$this->cookieStorage->clearAuthentication(true);
			}
			$this->reportExpiration($storageEntity);
			return null;
		}

		// Token was probably stolen
		$fraudReason = null;
		if ($this->fraudDetection && $storageEntity->getIp() !== $this->httpRequest->getRemoteAddress()) {
			$oldCountry = $this->resolveCountry($storageEntity->getIp());
			$newCountry = $this->resolveCountry($this->httpRequest->getRemoteAddress());
			if ($oldCountry !== null && $newCountry !== null && $oldCountry !== $newCountry) {
				// zmena zeme = fraud i pri shodnem User-Agentu (UA si utocnik zkopiruje snadno)
				$fraudReason = sprintf('country changed (%s -> %s)', $oldCountry, $newCountry);
			} elseif ($storageEntity->getUserAgent() !== $this->httpRequest->getHeader('User-Agent')) {
				$fraudReason = 'IP and User-Agent mismatch';
			}
		}
		if ($fraudReason) {
			if (!headers_sent()) {
				$this->cookieStorage->clearAuthentication(true);
			}

			$storageEntity->end();
			$storageEntity->setFraudData($this->httpRequest->getRemoteAddress(), $this->httpRequest->getHeader('User-Agent'));
			$connection = $this->internalEm->getConnection();
			$connection->beginTransaction();
			$this->internalEm->flush();
			$this->dispatchAuthEvent(
				self::TYPE_FRAUD_DETECTED,
				objectClass: $storageEntity->getObjectClass(),
				objectId: $storageEntity->getObjectId(),
				storageEntityId: $storageEntity->getId(),
				context: $storageEntity->getContext(),
				reason: $fraudReason,
			);
			$connection->commit();

			if ($this->onFraudDetection) {
				($this->onFraudDetection)($storageEntity);
			}

			return null;
		}

		$this->storageEntity = $storageEntity;

		/** @var DoctrineAuthenticatorIdentity $identity */
		if (!$realIdentity = $this->em->getRepository($storageEntity->getObjectClass())->find($storageEntity->getObjectId())) {
			return null;
		}

		// Deaktivovaný nebo anonymizovaný uživatel nesmí dál pracovat v session, kterou má z dřívějška
		if (!$this->isIdentityActive($realIdentity)) {
			$this->endSession($storageEntity, 'identity is not active');
			return null;
		}

		$absoluteExpiration = $this->absoluteExpirationCallback ? ($this->absoluteExpirationCallback)($realIdentity) : null;
		if ($absoluteExpiration !== null && $storageEntity->getCreatedAt()->modify('+' . $absoluteExpiration) < new DateTimeImmutable()) {
			$this->endSession($storageEntity, 'absolute expiration');
			return null;
		}
		$realIdentity->setAuthToken($token);
		$this->initIdentity($realIdentity, $storageEntity->getMetadata());

		// Extend db token expiration and update IP and User Agent header. The expiration moves
		// only once it would move by at least TOKEN_REFRESH_INTERVAL - otherwise every request
		// would write (on a Galera cluster replicated to all nodes) just to shift it by seconds.
		// Unchanged IP and User-Agent are not written either, flush() then does nothing.
		$storageEntity->setIp($this->httpRequest->getRemoteAddress());
		$storageEntity->setUserAgent($this->httpRequest->getHeader('User-Agent'));
		$validUntil = new DateTimeImmutable('+' . $this->getExpiration($realIdentity));
		if ($validUntil->getTimestamp() - $storageEntity->getValidUntil()->getTimestamp() >= self::TOKEN_REFRESH_INTERVAL) {
			$storageEntity->setValidUntil($validUntil);
		}
		$this->internalEm->flush();

		// Extend cookie expiration
		if (!headers_sent()) {
			$this->cookieStorage->saveAuthentication($identity);
		}

		return $realIdentity;
	}

	/**
	 * @throws OptimisticLockException
	 * @throws ORMException
	 * @throws JsonException
	 */
	public function clearIdentity(int|string|null $objectId = null, array $metadata = []): void
	{
		$invalidated = [];
		if ($objectId) {
			$qb = $this->internalEm->getRepository(StorageEntity::class)
				->createQueryBuilder('e')
				->where('e.validUntil > :now')
				->setParameter('now', new DateTimeImmutable())
				->andWhere('e.objectId = :objectId')
				->setParameter('objectId', $objectId);
			if ($metadata) {
				$qb->andWhere('JSON_CONTAINS(e.metadata, :metadata) = 1')
					->setParameter('metadata', Json::encode($metadata));
			}
			/** @var StorageEntity $_session */
			foreach ($qb->getQuery()->getResult() as $_session) {
				$_session->end();
				$invalidated[] = $_session;
			}
		} else {
			$this->storageEntity->end();
			$invalidated[] = $this->storageEntity;
		}
		$connection = $this->internalEm->getConnection();
		$connection->beginTransaction();
		$this->internalEm->flush();
		foreach ($invalidated as $_session) {
			$this->dispatchAuthEvent(
				self::TYPE_LOGOUT,
				objectClass: $_session->getObjectClass(),
				objectId: $_session->getObjectId(),
				storageEntityId: $_session->getId(),
				context: $_session->getContext(),
			);
		}
		$connection->commit();
	}
	
	public function getStorageEntity(): StorageEntity
	{
		return $this->storageEntity;
	}

	/**
	 * @return StorageEntity[]
	 */
	public function getActiveSessions(string $objectId): array
	{
		return $this->internalEm->getRepository(StorageEntity::class)
			->createQueryBuilder('e')
			->where('e.objectId = :objectId')
			->andWhere('e.validUntil > :now')
			->setParameter('objectId', $objectId)
			->setParameter('now', new DateTimeImmutable())
			->orderBy('e.createdAt', 'DESC')
			->getQuery()
			->getResult();
	}

	public function clearSession(int $sessionId): void
	{
		$session = $this->internalEm->getRepository(StorageEntity::class)->find($sessionId);
		if ($session) {
			$session->end();
			$connection = $this->internalEm->getConnection();
			$connection->beginTransaction();
			$this->internalEm->flush();
			$this->dispatchAuthEvent(
				self::TYPE_LOGOUT,
				objectClass: $session->getObjectClass(),
				objectId: $session->getObjectId(),
				storageEntityId: $session->getId(),
				context: $session->getContext(),
			);
			$connection->commit();
		}
	}

	public function getCurrentSessionId(): ?int
	{
		return isset($this->storageEntity) ? $this->storageEntity->getId() : null;
	}

	/**
	 * Deletes what the library keeps about an identity, for erasing an account (GDPR): its sessions,
	 * its auth log, sign-in attempts under its contacts and, with OnetimeTokenAuthenticator, its
	 * one-time tokens. Sessions end right away.
	 *
	 * $contacts are the login names the identity signs in or receives codes with (e-mail, phone number,
	 * username) - login_attempt, failed sign-ins in the auth log and tokens sent to a contact know the
	 * account only by them. Matched exactly, only ASCII case is ignored, so the records of a look-alike
	 * contact of somebody else stay. A contact is not bound to a context: records under it without an owner
	 * (login_attempt, failed sign-ins, tokens sent to it) are deleted for every identity that shares it,
	 * records owned by another identity or object (its sign-ins, its tokens) stay.
	 *
	 * Runs in a transaction on the project's connection, so inside the project's own transaction
	 * (deleting or anonymizing the identity) it commits or rolls back together with it. Sign the identity
	 * out before calling it - a sign-out afterwards writes a new auth log row, and within the transaction
	 * it would wait for rows locked here, as the authenticator writes over a connection of its own.
	 *
	 * @param list<?string> $contacts empty ones are skipped, so optional contacts can be passed as they are
	 * @throws InvalidArgumentException the identity has no id (called after remove() and flush)
	 */
	public function eraseIdentityData(DoctrineAuthenticatorIdentity $identity, array $contacts = []): void
	{
		$objectId = $identity->getAuthObjectId();
		if ($objectId === '') {
			throw new InvalidArgumentException('The identity has no id - call eraseIdentityData() before removing it and flushing, its records are found by the id.');
		}
		$contacts = array_values(array_filter($contacts, fn(?string $contact) => $contact !== null && $contact !== ''));
		$identityClass = $this->resolveEntityClass($identity::class);

		$this->em->getConnection()->transactional(function () use ($identity, $contacts, $identityClass, $objectId): void {
			$loginNames = [...$contacts, ...$this->eraseOnetimeTokens($identity, $contacts)];

			$this->deleteByIds(StorageEntity::class, $this->findIdsOfIdentity(StorageEntity::class, $identityClass, $objectId));
			$this->deleteByIds(AuthLog::class, array_unique([
				...$this->findIdsOfIdentity(AuthLog::class, $identityClass, $objectId),
				...$this->findIdsByLoginName(AuthLog::class, 'identity', $loginNames, unownedOnly: true),
			]));
			$this->deleteByIds(LoginAttempt::class, $this->findIdsByLoginName(LoginAttempt::class, 'username', $loginNames));
		});
	}

	/**
	 * Deletes the identity's one-time tokens within eraseIdentityData() and returns the login names
	 * they were recorded under in login_attempt and the auth log ('token:<hash>').
	 *
	 * @param list<string> $contacts
	 * @return list<string>
	 */
	protected function eraseOnetimeTokens(DoctrineAuthenticatorIdentity $identity, array $contacts): array
	{
		return [];
	}

	/** The class of a stored row may be a Doctrine proxy class, it is resolved to the entity. */
	protected function isObjectOf(?string $objectClass, string $entityClass): bool
	{
		return $objectClass !== null && is_a($this->resolveEntityClass($objectClass), $entityClass, true);
	}

	protected function resolveEntityClass(string $class): string
	{
		try {
			return $this->em->getClassMetadata($class)->getName();
		} catch (MappingException | OrmMappingException) {
			return $class;
		}
	}

	/**
	 * Login names are matched case-insensitively in SQL (LOWER(), on MySQL also by the column collation,
	 * ignoring diacritics) and then exactly here, only ASCII case is ignored.
	 *
	 * @param list<string> $loginNames
	 * @param bool $unownedOnly skips rows of an owner - those of the identity are found by its id, others stay
	 * @return list<int|string>
	 */
	private function findIdsByLoginName(string $entityClass, string $field, array $loginNames, bool $unownedOnly = false): array
	{
		if (!$loginNames) {
			return [];
		}

		$wanted = array_flip(array_map('strtolower', $loginNames));
		$qb = $this->em->createQueryBuilder()
			->select('e.id', 'e.' . $field . ' AS loginName')
			->from($entityClass, 'e')
			->where('LOWER(e.' . $field . ') IN (:loginNames)')
			->setParameter('loginNames', array_values(array_unique(array_map('mb_strtolower', $loginNames))));
		if ($unownedOnly) {
			$qb->andWhere('e.objectId IS NULL');
		}
		$rows = $qb->getQuery()->getArrayResult();

		return array_column(array_filter($rows, fn(array $row) => isset($wanted[strtolower((string) $row['loginName'])])), 'id');
	}

	/**
	 * Rows are selected first and deleted by id: a DELETE filtering the unindexed auth_log would lock
	 * (InnoDB) everything it scans until the commit, and with it the sign-ins writing there.
	 *
	 * @param list<int|string> $ids
	 */
	protected function deleteByIds(string $entityClass, array $ids): void
	{
		foreach (array_chunk($ids, self::ERASE_BATCH_SIZE) as $chunk) {
			$this->em->createQueryBuilder()
				->delete($entityClass, 'e')
				->where('e.id IN (:ids)')
				->setParameter('ids', $chunk)
				->getQuery()
				->execute();
		}
	}

	/** @return list<int|string> */
	private function findIdsOfIdentity(string $entityClass, string $identityClass, string $objectId): array
	{
		$rows = $this->em->createQueryBuilder()
			->select('e.id', 'e.objectClass')
			->from($entityClass, 'e')
			->where('e.objectId = :objectId')
			->setParameter('objectId', $objectId)
			->getQuery()
			->getArrayResult();

		return array_column(array_filter($rows, fn(array $row) => $this->isObjectOf($row['objectClass'], $identityClass)), 'id');
	}

	protected function findSession(#[\SensitiveParameter] string $token): ?StorageEntity
	{
		return $this->internalEm->getRepository(StorageEntity::class)
			->createQueryBuilder('e')
			->where('e.token = :token')
			->setParameter('token', hash('sha256', $token))
			->getQuery()
			->getOneOrNullResult();
	}

	/**
	 * Bez hesla se $username bere jako jednorázový token: do login_attempt a auth logu jde jen jeho hash
	 * a úspěch se nezaznamenává (token není účet, který z adresy chodí - nesmí zvedat strop pro spray).
	 * Autentizátor, který volá authenticate($email, null) s jiným významem, by v logu měl hash místo e-mailu.
	 *
	 * @return TIdentity
	 */
	final public function authenticate(#[\SensitiveParameter] string $username, #[\SensitiveParameter] ?string $password = null, ?string $context = null, array $metadata = []): IIdentity
	{
		// Bez hesla je $username jednorázový token - do login_attempt a auth logu jen jeho hash,
		// surový token by z databáze šel použít k přihlášení (v onetime_token je jen hash)
		$attemptName = $password === null ? 'token:' . $this->hashOnetimeToken($username) : $username;

		$this->authLogIdentity = $attemptName;
		$deviceId = $this->resolveTrustedDevice($metadata);
		$this->authDevice = $deviceId !== null ? LoginAttempt::hashDevice($deviceId) : null;
		try {
			$this->checkLoginAttempts($attemptName);
			$user = $this->verifyCredentials($username, $password, $context, $metadata);
		} catch (AuthenticationException $e) {
			$this->recordFailedLoginAttempt($attemptName, $e, $context);
			throw $e;
		}

		if ($password !== null) {
			$this->recordSuccessfulLoginAttempt($attemptName);
		}

		// The metadata go to the session and the auth log - the identifier read from there would let
		// anybody claim the trusted device
		$user->setAuthMetadata($deviceId !== null ? $this->withoutDeviceId($metadata, $deviceId) : $metadata);
		return $user;
	}

	/**
	 * How a one-time token is written to login_attempt and the auth log - OnetimeTokenAuthenticator
	 * uses the hash of onetime_token.token, keyed when the project sets a key.
	 */
	protected function hashOnetimeToken(#[\SensitiveParameter] string $token): string
	{
		return hash('sha256', $token);
	}

	/**
	 * Ukončí session z wakeupIdentity() - i v přehledu aktivních session (validUntil) - a zapíše proč
	 */
	private function endSession(StorageEntity $storageEntity, string $reason): void
	{
		if (!headers_sent()) {
			$this->cookieStorage->clearAuthentication(true);
		}

		$storageEntity->end();
		$connection = $this->internalEm->getConnection();
		$connection->beginTransaction();
		$this->internalEm->flush();
		$this->dispatchAuthEvent(
			self::TYPE_LOGOUT,
			objectClass: $storageEntity->getObjectClass(),
			objectId: $storageEntity->getObjectId(),
			storageEntityId: $storageEntity->getId(),
			context: $storageEntity->getContext(),
			reason: $reason,
		);
		$connection->commit();
	}

	/**
	 * Session, které vypršela klouzavá expirace, ohlásí jako TYPE_LOGOUT s důvodem 'expiration' - až když
	 * s její cookie někdo přijde. Session, se kterou už nikdo nepřijde, se neohlásí nikdy (smaže ji
	 * doctrine-authenticator:clear-expired-sessions); validUntil zůstává, kdy opravdu vypršela.
	 */
	private function reportExpiration(StorageEntity $storageEntity): void
	{
		$connection = $this->internalEm->getConnection();
		$connection->beginTransaction();
		// Podmíněný UPDATE, ne flush: starou cookie pošle často víc requestů naráz (záložky a AJAX po návratu
		// k počítači) nebo opakovaně (klient, který smazání cookie nezpracuje) - ohlásit se má jen jednou
		$reported = $this->internalEm->createQueryBuilder()
			->update(StorageEntity::class, 'e')
			->set('e.endedAt', 'e.validUntil')
			->where('e.id = :id')
			->andWhere('e.endedAt IS NULL')
			->setParameter('id', $storageEntity->getId())
			->getQuery()
			->execute();
		if ($reported) {
			$this->dispatchAuthEvent(
				self::TYPE_LOGOUT,
				objectClass: $storageEntity->getObjectClass(),
				objectId: $storageEntity->getObjectId(),
				storageEntityId: $storageEntity->getId(),
				context: $storageEntity->getContext(),
				reason: 'expiration',
			);
		}
		$connection->commit();
	}

	/**
	 * Smí se identita přihlásit a zůstat přihlášená - výchozí podle getIsActive(), má-li ji.
	 */
	protected function isIdentityActive(DoctrineAuthenticatorIdentity $identity): bool
	{
		return !method_exists($identity, 'getIsActive') || $identity->getIsActive();
	}

	/**
	 * @throws TooManyLoginAttemptsException
	 */
	protected function checkLoginAttempts(string $username): void
	{
		if ($this->getLoginThrottleStatus($username)->isBlocked()) {
			throw new TooManyLoginAttemptsException();
		}
	}

	/**
	 * How much budget is left for this login name and, once it is gone, when it comes back.
	 *
	 * This is the same code that decides whether to refuse a sign-in ({@see checkLoginAttempts()}),
	 * deliberately: a caller that renders "one attempt left" from its own copy of the counters
	 * would drift from what the authenticator actually enforces, and the message would promise
	 * an attempt that no longer exists.
	 *
	 * Remaining attempts are the minimum over the counters, the unblock time their maximum -
	 * a sign-in is refused while any counter is over its limit, so the user is let back in only
	 * by the one that expires last.
	 *
	 * The trusted device comes from $metadata (as passed to authenticate()); without it, from
	 * the last authenticate() call of this request, so a status read after a failed sign-in
	 * matches what that sign-in was judged by.
	 */
	public function getLoginThrottleStatus(string $username, array $metadata = []): LoginThrottleStatus
	{
		$ipAddress = $this->httpRequest->getRemoteAddress();
		if (!$ipAddress) {
			return new LoginThrottleStatus(null, false, null);
		}

		$device = $this->authDevice;
		if ($metadata) {
			$deviceId = $this->resolveTrustedDevice($metadata);
			$device = $deviceId !== null ? LoginAttempt::hashDevice($deviceId) : null;
		}

		return $this->evaluateLoginThrottle($username, $ipAddress, $device);
	}

	/**
	 * Is the account-wide counter (all IPs) over its limit right now? Independent of the
	 * address and device asking - for an administration showing locked accounts, where
	 * the administrator's own address must not make an account look open.
	 */
	public function isAccountLocked(string $username): bool
	{
		return $this->evaluateLoginThrottle($username, null, null)->isBlocked();
	}

	/**
	 * Unlocks the account before its window runs out: deletes its counted failed attempts from
	 * every address. Known-good markers stay, attempts refused by the throttling stay for the
	 * record. For an administrator, and after a password reset by e-mail - receiving the link
	 * proves the mailbox, which is what the lock was waiting for.
	 *
	 * The auth log records it only for an account that is locked - after a password reset it is
	 * called every time, and "unlocked" without a lock before it would be misleading.
	 */
	public function unlockAccount(string $username): void
	{
		$locked = $this->isAccountLocked($username);

		$connection = $this->internalEm->getConnection();
		$connection->beginTransaction();
		$this->failedAttemptsQb(null, LoginAttempt::normalizeUsername($username), null)
			->delete()
			->getQuery()
			->execute();
		if ($locked) {
			$this->dispatchAuthEvent(self::TYPE_ACCOUNT_UNLOCKED, identity: $username);
		}
		$connection->commit();
	}

	/**
	 * @param string|null $ipAddress null = only the account-wide counter, as nobody in particular
	 */
	private function evaluateLoginThrottle(string $username, ?string $ipAddress, ?string $device): LoginThrottleStatus
	{
		$username = LoginAttempt::normalizeUsername($username);

		if ($this->maxLoginAttempts <= 0) {
			return new LoginThrottleStatus(null, false, null);
		}

		$now = new DateTimeImmutable();
		// Derived from $now rather than built on its own, so the window has an exact length:
		// two separate constructor calls differ by microseconds and the unblock time computed
		// from them would then differ between calls too.
		$since = $now->modify($this->loginAttemptTimeout);

		$trusted = $ipAddress !== null && $this->isTrustedForAccount($ipAddress, $username, $device);

		$remaining = null;
		$blocked = false;
		$blockedUntil = null;

		$evaluate = function (int $used, int $limit, callable $expiresAt) use (&$remaining, &$blocked, &$blockedUntil, $since, $now): void {
			if ($limit <= 0) {
				return;
			}

			$left = max(0, $limit - $used);
			$remaining = $remaining === null ? $left : min($remaining, $left);

			if ($used < $limit) {
				return;
			}

			// Over the limit is the whole decision - the unblock time below is only there to
			// be shown. If those two were one value, a query that came back empty would turn
			// a refused sign-in into an allowed one.
			$blocked = true;

			// The window slides, so the budget reopens once (used - limit + 1) of the oldest
			// attempts have aged out of it - the one at offset (used - limit) is the last of them.
			if (!$freedAt = $expiresAt($used - $limit)) {
				return;
			}

			// An attempt leaves the window once it is older than the window itself; the extra
			// second keeps a user who retries exactly on the boundary from being refused again.
			$until = $freedAt->add($since->diff($now))->modify('+1 second');

			if ($blockedUntil === null || $until > $blockedUntil) {
				$blockedUntil = $until;
			}
		};

		if ($ipAddress !== null) {
			$evaluate(
				$this->countFailedAttempts($since, $username, $ipAddress),
				$trusted ? $this->maxLoginAttempts * $this->trustedIpMultiplier : $this->maxLoginAttempts,
				fn (int $offset) => $this->failedAttemptAt($since, $offset, $username, $ipAddress),
			);
		}

		// IP-independent, so an attacker rotating source addresses does not get a fresh
		// budget against the same account. Skipped for a known-good address or device,
		// otherwise an attacker could lock the rightful owner out of their own machine.
		if (!$trusted) {
			$evaluate(
				$this->countFailedAttempts($since, $username),
				$this->maxAccountLoginAttempts,
				fn (int $offset) => $this->failedAttemptAt($since, $offset, $username),
			);
		}

		// The budget scales with how many accounts the address is already known to serve,
		// so a shared outbound IP earns its headroom instead of needing a hand-kept
		// whitelist; an address nobody has ever signed in from starts at the bare minimum.
		// The known-account count is only reached for once the base budget is gone, so the
		// common path stays at a single query.
		//
		// It only joins in once it actually blocks: its counter is distinct accounts, not
		// attempts against this one, so a partial count would report a meaningless remainder.
		if ($this->maxSprayedAccounts > 0 && $ipAddress !== null) {
			$sprayed = $this->countSprayedAccounts($since, $ipAddress);

			if ($sprayed >= $this->maxSprayedAccounts) {
				$limit = $this->maxSprayedAccounts + $this->countKnownAccounts($now, $ipAddress);

				if ($sprayed >= $limit) {
					$evaluate($sprayed, $limit, fn (int $offset) => $this->sprayedAccountExpiresAt($since, $ipAddress, $offset));
				}
			}
		}

		return new LoginThrottleStatus($remaining, $blocked, $blockedUntil);
	}

	/** Failed attempts in the current window, for one account and optionally one address. */
	private function countFailedAttempts(DateTimeImmutable $since, string $username, ?string $ipAddress = null): int
	{
		return (int) $this->failedAttemptsQb($since, $username, $ipAddress)
			->select('COUNT(la.id)')
			->getQuery()
			->getSingleScalarResult();
	}

	/** When the $offset-th oldest failed attempt in the window was made. */
	private function failedAttemptAt(DateTimeImmutable $since, int $offset, string $username, ?string $ipAddress = null): ?DateTimeImmutable
	{
		$row = $this->failedAttemptsQb($since, $username, $ipAddress)
			->select('la.createdAt')
			->orderBy('la.createdAt', 'ASC')
			->setFirstResult($offset)
			->setMaxResults(1)
			->getQuery()
			->getOneOrNullResult();

		return $row['createdAt'] ?? null;
	}

	/**
	 * Attempts already rejected by the throttling are logged for auditing, but must not
	 * be counted here - otherwise every blocked attempt would move the sliding window
	 * and keep the account locked out for as long as the requests keep coming.
	 */
	private function failedAttemptsQb(?DateTimeImmutable $since, string $username, ?string $ipAddress): QueryBuilder
	{
		$qb = $this->internalEm->createQueryBuilder()
			->from(LoginAttempt::class, 'la')
			->where('la.username = :username')
			->andWhere('la.successful = false')
			->andWhere('(la.exception IS NULL OR la.exception != :throttledException)')
			->setParameter('username', $username)
			->setParameter('throttledException', TooManyLoginAttemptsException::class);

		if ($since !== null) {
			$qb->andWhere('la.createdAt > :createdAfter')->setParameter('createdAfter', $since);
		}

		if ($ipAddress !== null) {
			$qb->andWhere('la.ipAddress = :ipAddress')->setParameter('ipAddress', $ipAddress);
		}

		return $qb;
	}

	/** How many distinct accounts this address has failed on in the current window. */
	private function countSprayedAccounts(DateTimeImmutable $since, string $ipAddress): int
	{
		return (int) $this->sprayedAccountsQb($since, $ipAddress)
			->select('COUNT(DISTINCT la.username)')
			->getQuery()
			->getSingleScalarResult();
	}

	/**
	 * When the $offset-th account in turn drops out of the spray counter. An account stops
	 * counting only with its last attempt, hence MAX() rather than MIN().
	 */
	private function sprayedAccountExpiresAt(DateTimeImmutable $since, string $ipAddress, int $offset): ?DateTimeImmutable
	{
		$row = $this->sprayedAccountsQb($since, $ipAddress)
			->select('MAX(la.createdAt) AS lastAttemptAt')
			->groupBy('la.username')
			->orderBy('lastAttemptAt', 'ASC')
			->setFirstResult($offset)
			->setMaxResults(1)
			->getQuery()
			->getOneOrNullResult();

		return isset($row['lastAttemptAt']) ? new DateTimeImmutable((string) $row['lastAttemptAt']) : null;
	}

	private function sprayedAccountsQb(DateTimeImmutable $since, string $ipAddress): QueryBuilder
	{
		return $this->internalEm->createQueryBuilder()
			->from(LoginAttempt::class, 'la')
			->where('la.ipAddress = :ipAddress')
			->andWhere('la.successful = false')
			->andWhere('la.createdAt > :createdAfter')
			->andWhere('(la.exception IS NULL OR la.exception != :throttledException)')
			->setParameter('ipAddress', $ipAddress)
			->setParameter('createdAfter', $since)
			->setParameter('throttledException', TooManyLoginAttemptsException::class);
	}

	/**
	 * How many distinct accounts this address has successfully signed in recently - the
	 * size of the population legitimately sitting behind it. A venue with a hundred
	 * terminals reports a hundred; an address an attacker just rented reports nothing.
	 */
	private function countKnownAccounts(DateTimeImmutable $now, string $ipAddress): int
	{
		return (int) $this->internalEm->createQueryBuilder()
			->select('COUNT(DISTINCT la.username)')
			->from(LoginAttempt::class, 'la')
			->where('la.ipAddress = :ipAddress')
			->andWhere('la.successful = true')
			->andWhere('la.createdAt > :createdAfter')
			->setParameter('ipAddress', $ipAddress)
			->setParameter('createdAfter', $now->modify($this->trustedIpPeriod))
			->getQuery()
			->getSingleScalarResult();
	}

	/**
	 * Has this address or this device successfully signed this account in recently?
	 *
	 * Two queries rather than one with OR, so each is served by its own index and a sign-in
	 * without a device costs the same single query as before devices existed.
	 */
	private function isTrustedForAccount(string $ipAddress, string $username, ?string $device): bool
	{
		return $this->hasKnownGoodMarker($username, 'ipAddress', $ipAddress)
			|| ($device !== null && $this->hasKnownGoodMarker($username, 'device', $device));
	}

	private function hasKnownGoodMarker(string $username, string $field, string $value): bool
	{
		$count = $this->internalEm->createQueryBuilder()
			->select('COUNT(la.id)')
			->from(LoginAttempt::class, 'la')
			->where('la.username = :username')
			->andWhere('la.' . $field . ' = :value')
			->andWhere('la.successful = true')
			->andWhere('la.createdAt > :createdAfter')
			->setParameter('username', $username)
			->setParameter('value', $value)
			->setParameter('createdAfter', new DateTimeImmutable($this->trustedIpPeriod))
			->getQuery()
			->getSingleScalarResult();

		return $count > 0;
	}

	protected function recordFailedLoginAttempt(string $username, AuthenticationException $exception, ?string $context = null): void
	{
		$ipAddress = $this->httpRequest->getRemoteAddress();

		// LoginAttempt zustava vazany na throttling; auditni zaznam vznika vzdy
		$connection = $this->internalEm->getConnection();
		$connection->beginTransaction();
		$countedAttempt = null;
		if ($this->maxLoginAttempts > 0 && $ipAddress) {
			$loginAttempt = new LoginAttempt($ipAddress, $username, $exception);
			$this->internalEm->persist($loginAttempt);
			$this->internalEm->flush();
			$countedAttempt = $exception instanceof TooManyLoginAttemptsException ? null : $loginAttempt;
		}
		$this->dispatchAuthEvent(
			$exception instanceof TooManyLoginAttemptsException ? self::TYPE_LOGIN_BLOCKED : self::TYPE_LOGIN_FAILED,
			identity: $username,
			context: $context,
			reason: get_class($exception),
		);
		$connection->commit();

		if ($countedAttempt) {
			$this->reportAccountLock($countedAttempt, $username, $context);
		}
	}

	/**
	 * Reports the lock when the account-wide counter is over its limit and nobody has reported it yet.
	 *
	 * Runs after the attempt is committed: attempts recorded at the same time do not see each other
	 * inside their transactions, so each of them would find the counter below the limit and the lock
	 * would go unreported. After the commit the last of them always sees them all, and the unique
	 * lockKey lets exactly one through. Not a named lock (GET_LOCK) - Percona XtraDB Cluster refuses it.
	 */
	private function reportAccountLock(LoginAttempt $attempt, string $username, ?string $context): void
	{
		if ($this->maxAccountLoginAttempts <= 0 || !$this->onAccountLocked && !$this->onAuthEvent && !$this->authLog) {
			return;
		}

		$status = $this->evaluateLoginThrottle($username, null, null);
		if (!$status->isBlocked()) {
			return;
		}

		$lockKey = LoginAttempt::lockKey($username);

		// On its own, not in the transaction below: matching no row it would leave a gap lock on
		// the key in MySQL, and two attempts holding it would deadlock on claiming the key.
		$this->internalEm->createQueryBuilder()
			->update(LoginAttempt::class, 'la')
			->set('la.lockKey', 'NULL')
			->where('la.lockKey = :lockKey')
			->andWhere('la.createdAt <= :expiredBefore')
			->setParameter('lockKey', $lockKey)
			->setParameter('expiredBefore', new DateTimeImmutable($this->loginAttemptTimeout))
			->getQuery()
			->execute();

		$connection = $this->internalEm->getConnection();
		$connection->beginTransaction();
		try {
			$claimed = $this->internalEm->createQueryBuilder()
				->update(LoginAttempt::class, 'la')
				->set('la.lockKey', ':lockKey')
				->where('la.id = :id')
				->setParameter('lockKey', $lockKey)
				->setParameter('id', $attempt->getId())
				->getQuery()
				->execute();
		} catch (UniqueConstraintViolationException) {
			$connection->rollBack();
			return;
		}
		// No row: a successful sign-in or unlockAccount() has opened the account meanwhile
		if ($claimed) {
			$this->dispatchAuthEvent(self::TYPE_ACCOUNT_LOCKED, identity: $username, context: $context);
		}
		$connection->commit();

		// After the commit - a listener sending an e-mail must not hold the transaction open
		if ($claimed) {
			Arrays::invoke($this->onAccountLocked, $username, $status, $context);
		}
	}

	/**
	 * Proving knowledge of the password clears that account's failed attempts - the
	 * window must not carry a few typos over into the next sign-in - and marks the
	 * pair (IP, account), and with a trusted device also (device, account), as known-good.
	 *
	 * The marker is refreshed in place rather than appended, so a combination (IP, account,
	 * device) costs one row no matter how often it signs in; markers older than the trusted
	 * period are dropped on the way, which keeps the table from growing with addresses the
	 * account no longer uses.
	 */
	private function recordSuccessfulLoginAttempt(string $username): void
	{
		$ipAddress = $this->httpRequest->getRemoteAddress();
		if ($this->maxLoginAttempts <= 0 || !$ipAddress) {
			return;
		}
		$username = LoginAttempt::normalizeUsername($username);

		$now = new DateTimeImmutable();

		$this->internalEm->createQueryBuilder()
			->delete(LoginAttempt::class, 'la')
			->where('la.username = :username')
			->andWhere('(la.successful = false OR la.createdAt <= :trustedBefore)')
			->setParameter('username', $username)
			->setParameter('trustedBefore', new DateTimeImmutable($this->trustedIpPeriod))
			->getQuery()
			->execute();

		$refresh = $this->internalEm->createQueryBuilder()
			->update(LoginAttempt::class, 'la')
			->set('la.createdAt', ':now')
			->where('la.username = :username')
			->andWhere('la.ipAddress = :ipAddress')
			->andWhere('la.successful = true')
			->setParameter('now', $now)
			->setParameter('username', $username)
			->setParameter('ipAddress', $ipAddress);
		if ($this->authDevice !== null) {
			$refresh->andWhere('la.device = :device')->setParameter('device', $this->authDevice);
		} else {
			$refresh->andWhere('la.device IS NULL');
		}

		if (!$refresh->getQuery()->execute()) {
			$this->internalEm->persist(new LoginAttempt($ipAddress, $username, successful: true, device: $this->authDevice));
			$this->internalEm->flush();
		}
	}

	/**
	 * ISO kod zeme pro IP, nebo null pri jakemkoliv problemu (fail open -
	 * vypadek geo databaze nesmi odhlasovat uzivatele).
	 */
	private function resolveCountry(?string $ip): ?string
	{
		if (!$this->geoIpDbPath || !$ip) {
			return null;
		}

		try {
			$this->geoIpReader ??= new \GeoIp2\Database\Reader($this->geoIpDbPath);
			return $this->geoIpReader->country($ip)->country->isoCode;
		} catch (\Throwable) {
			return null;
		}
	}

	/**
	 * Zapis auditni udalosti primym insertem pres DBAL (mimo ORM - zadna
	 * unit of work, zadne lifecycle eventy). Nazvy tabulky a sloupcu se
	 * berou z ClassMetadata, takze respektuji naming strategy projektu.
	 * Bezi na spojeni internalEm - volajici ji muze obalit transakci
	 * spolecne s flush() souvisejicich entit.
	 */
	private function dispatchAuthEvent(
		string $type,
		?string $identity = null,
		?string $objectClass = null,
		?string $objectId = null,
		?int $storageEntityId = null,
		?string $context = null,
		?string $reason = null,
		?array $metadata = null,
	): void
	{
		if (!$this->onAuthEvent && !$this->authLog) {
			return;
		}

		// Utocnik ovlada delku identity, duvodu i User-Agentu - zkracuje se uz tady,
		// aby to nerozbilo zapis ani na strane posluchace. Zkracene hodnoty se pak
		// pouzivaji dal; drive se User-Agent za timhle radkem znovu precetl z hlavicky
		// a orez se tim zahodil, takze dost dlouha hlavicka shodila cely insert.
		$identity = $identity !== null ? mb_substr($identity, 0, self::IDENTITY_MAX_LENGTH) : null;
		$reason = $reason !== null ? mb_substr($reason, 0, self::REASON_MAX_LENGTH) : null;
		$userAgentHeader = $this->httpRequest->getHeader('User-Agent');
		$userAgent = $userAgentHeader !== null ? mb_substr($userAgentHeader, 0, self::USER_AGENT_MAX_LENGTH) : null;

		Arrays::invoke(
			$this->onAuthEvent,
			$type,
			$identity,
			$objectClass,
			$objectId,
			$storageEntityId,
			$context,
			$reason,
			$metadata,
		);

		if (!$this->authLog) {
			return;
		}

		$this->writeAuthLog($type, $identity, $objectClass, $objectId, $storageEntityId, $context, $reason, $metadata, $userAgent);
	}

	/**
	 * Zapis do vlastni tabulky auth_log - viz setAuthLog().
	 *
	 * Pres DBAL, ne pres ORM: radek logu nema co delat v identity mape a nesmi ho
	 * ovlivnit flush rozpracovanych entit. Bezi na spojeni internalEm, takze ho volajici
	 * muze obalit transakci spolecne s flushem souvisejicich entit - prihlaseni bez
	 * zaznamu (a naopak) tak nenastane.
	 */
	private function writeAuthLog(
		string $type,
		?string $identity,
		?string $objectClass,
		?string $objectId,
		?int $storageEntityId,
		?string $context,
		?string $reason,
		?array $metadata,
		?string $userAgent,
	): void
	{
		$meta = $this->internalEm->getClassMetadata(AuthLog::class);

		$this->internalEm->getConnection()->insert(
			$meta->getTableName(),
			[
				$meta->getColumnName('type') => $type,
				$meta->getColumnName('identity') => $identity,
				$meta->getColumnName('objectClass') => $objectClass,
				$meta->getColumnName('objectId') => $objectId,
				$meta->getColumnName('storageEntityId') => $storageEntityId,
				$meta->getColumnName('context') => $context,
				// delku IP ovlada klient (X-Forwarded-For) - nesmi rozbit insert
				$meta->getColumnName('ip') => mb_substr((string) $this->httpRequest->getRemoteAddress(), 0, 45),
				$meta->getColumnName('userAgent') => $userAgent,
				$meta->getColumnName('reason') => $reason,
				$meta->getColumnName('metadata') => $metadata,
				// UTC, at jde zaznam korelovat s ostatnimi logy a nebyl pri prechodu
				// na zimni cas nejednoznacny (2:30 nastane dvakrat)
				$meta->getColumnName('createdAt') => new DateTimeImmutable('now', new DateTimeZone('UTC')),
			],
			[
				$meta->getColumnName('storageEntityId') => Types::INTEGER,
				$meta->getColumnName('metadata') => Types::JSON,
				$meta->getColumnName('createdAt') => Types::DATETIME_IMMUTABLE,
			]
		);
	}

	private function createEntityManager(): EntityManager
	{
		return new EntityManager(DriverManager::getConnection($this->em->getConnection()->getParams()), $this->em->getConfiguration());
	}

	/** @param TIdentity $identity */
	protected function initIdentity(IIdentity $identity, array $metadata): void
	{
	}
}
