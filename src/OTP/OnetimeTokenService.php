<?php
declare(strict_types=1);

namespace ADT\DoctrineAuthenticator\OTP;

use ADT\DoctrineComponents\Entities\Entity;
use Closure;
use DateTimeImmutable;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;
use Nette\Utils\Random;

final class OnetimeTokenService
{
	private const int MAX_TOKENS_PER_IP = 5;
	private const string CHECK_TIMEFRAME = '-15 minutes';
	private const int MIN_HASH_KEY_LENGTH = 32;

	private ?string $hashKey = null;

	/** @var (Closure(OnetimeToken): bool)|null */
	protected ?Closure $invalidateOtherTokensCallback = null;

	public function __construct(protected EntityManagerInterface $em)
	{
	}

	/**
	 * Turns on invalidateOtherTokens(): the callback gets the used token and decides whether the other
	 * tokens of its recipient stop being valid. Without a callback nothing is invalidated - a recipient
	 * who asked for a link twice can still use the other one.
	 *
	 * @param (Closure(OnetimeToken): bool)|null $callback
	 */
	public function setInvalidateOtherTokensCallback(?Closure $callback): void
	{
		$this->invalidateOtherTokensCallback = $callback;
	}

	/**
	 * Stores tokens as HMAC-SHA256 with this key instead of a plain SHA-256. A short code (a few
	 * characters) has so few combinations that its plain hash taken from a database dump or backup
	 * is reversed by trying them all; without the key, which is not in the database, it is not.
	 *
	 * Tokens saved before the key was set keep working until they expire - findToken() looks a token
	 * up by both hashes. Changing the key invalidates every token saved with the previous one.
	 */
	public function setHashKey(#[\SensitiveParameter] ?string $hashKey): void
	{
		if ($hashKey !== null && strlen($hashKey) < self::MIN_HASH_KEY_LENGTH) {
			throw new InvalidArgumentException('The one-time token hash key must be at least ' . self::MIN_HASH_KEY_LENGTH . ' characters long.');
		}
		$this->hashKey = $hashKey;
	}

	/**
	 * The value stored in onetime_token.token - also what the authenticator writes to login_attempt
	 * and the auth log instead of the token, so the records stay correlatable.
	 */
	public function hashToken(#[\SensitiveParameter] string $token): string
	{
		return $this->hashKey !== null
			? hash_hmac('sha256', $token, $this->hashKey)
			: hash('sha256', $token);
	}

	/**
	 * $checkLimit counts unused tokens per IP address. Behind a proxy that does not pass the client
	 * address all clients share one REMOTE_ADDR and five requests of anyone block everybody - such
	 * a project turns it off and limits tokens per identifier instead.
	 *
	 * $maxPerIdentifier limits tokens sent to one identifier (e-mail, phone) within the check timeframe,
	 * used ones included: it protects the recipient from flooding and an SMS gateway from costs, which
	 * come with sending, not with using. The identifier is compared case-insensitively (on MySQL also
	 * by the column collation), so a differently written address does not get a budget of its own.
	 *
	 * $invalidatePrevious invalidates the unused tokens of the same type sent to the same identifier or
	 * owned by the same entity, so only the newest one is valid. With a short code every token that is
	 * valid at the same time is one more chance for each guess. Off by default - a project that sends
	 * a code to several contacts at once (SMS and e-mail) expects all of them to work.
	 *
	 * @throws TooManyTokenAttemptsException
	 */
	public function saveToken(OnetimeTokenType $type, DateTimeImmutable $validUntil, ?Entity $entity = null, ?string $identifier = null, int $length = 32, bool $checkLimit = true, ?int $maxPerIdentifier = null, bool $invalidatePrevious = false): string
	{
		if ($checkLimit) {
			$this->checkTokenLimit();
		}
		if ($maxPerIdentifier !== null && $identifier !== null) {
			$this->checkIdentifierLimit($identifier, $maxPerIdentifier);
		}
		if ($invalidatePrevious) {
			$this->invalidateTokens($type->value, $identifier, $entity ? $entity::class : null, $entity?->getId());
		}

		$token = Random::generate($length, '123456789ABCDEFGHJKLMNPQRSTUVWXYZ');

		$onetimeToken = new OnetimeToken();
		$onetimeToken
			->setType($type->value)
			->setValidUntil($validUntil)
			->setObjectClass($entity ? $entity::class : null)
			->setObjectId($entity?->getId())
			->setIdentifier($identifier)
			->setToken($this->hashToken($token))
			->setIpAddress($_SERVER['REMOTE_ADDR'] ?? null);
		$this->em->persist($onetimeToken);
		$this->em->flush();

		return $token;
	}

	public function findToken(OnetimeTokenType $type, #[\SensitiveParameter] string $token, ?string $identifier = null, bool $markAsUsed = true): ?OnetimeToken
	{
		$hashedTokens = [$this->hashToken($token)];
		if ($this->hashKey !== null) {
			$hashedTokens[] = hash('sha256', $token);
		}
		$now = new DateTimeImmutable();

		$qb = $this->em->createQueryBuilder();
		$qb->select('ot')
			->from(OnetimeToken::class, 'ot')
			->where('ot.type = :type')
			->andWhere('ot.token IN (:tokens)')
			->andWhere('ot.validUntil > :now')
			->andWhere('ot.usedAt IS NULL')
			->setParameter('type', $type->value)
			->setParameter('tokens', $hashedTokens)
			->setParameter('now', $now);

		if ($identifier !== null) {
			$qb->andWhere('(LOWER(ot.identifier) = LOWER(:identifier) OR ot.identifier IS NULL)')
				->setParameter('identifier', $identifier);
		} else {
			$qb->andWhere('ot.identifier IS NULL');
		}

		/** @var OnetimeToken|null $onetimeToken */
		$onetimeToken = $qb->getQuery()->getOneOrNullResult();

		// The query ignores case (LOWER(), on PostgreSQL `=` alone would not) and on MySQL also diacritics
		// by the column collation - a token
		// sent to "gmáil.com" would then prove "gmail.com". A token bound to an identifier is valid only
		// for the same one; only ASCII case is ignored (e-mail domains, a user typing capitals).
		if ($onetimeToken && $identifier !== null && $onetimeToken->getIdentifier() !== null
			&& !self::isSameIdentifier($onetimeToken->getIdentifier(), $identifier)
		) {
			return null;
		}

		if ($onetimeToken && $markAsUsed) {
			$onetimeToken->setUsedAt(new DateTimeImmutable());
			$this->em->flush();
		}

		return $onetimeToken;
	}

	/**
	 * Invalidates the unused tokens of the same type sent to the same identifier or owned by the same
	 * entity as $onetimeToken, when setInvalidateOtherTokensCallback() allows it. Called once the token
	 * signed in or proved a contact - the others only keep the window for guessing open.
	 */
	public function invalidateOtherTokens(OnetimeToken $onetimeToken): void
	{
		if (!$this->invalidateOtherTokensCallback || !($this->invalidateOtherTokensCallback)($onetimeToken)) {
			return;
		}

		$this->invalidateTokens(
			$onetimeToken->getType(),
			$onetimeToken->getIdentifier(),
			$onetimeToken->getObjectClass(),
			$onetimeToken->getObjectId(),
			$onetimeToken->getId(),
		);
	}

	/**
	 * Sets validUntil to now instead of usedAt: the tokens were not used, and the limit per IP counts
	 * only unused ones. A token with neither an identifier nor an owner is left alone - nothing ties
	 * it to the others.
	 *
	 * Candidates are selected in SQL, which compares the identifier ignoring case (on MySQL also
	 * diacritics by the column collation), and only those sent to the same identifier (isSameIdentifier())
	 * are invalidated - a code proved for "gmáil.com" must not invalidate the pending code of "gmail.com".
	 */
	private function invalidateTokens(string $type, ?string $identifier, ?string $objectClass, ?int $objectId, ?int $exceptId = null): void
	{
		$owner = $objectClass !== null && $objectId !== null;
		if ($identifier === null && !$owner) {
			return;
		}

		$now = new DateTimeImmutable();
		$qb = $this->em->createQueryBuilder()
			->select('ot.id', 'ot.identifier', 'ot.objectClass', 'ot.objectId')
			->from(OnetimeToken::class, 'ot')
			->where('ot.type = :type')
			->andWhere('ot.usedAt IS NULL')
			->andWhere('ot.validUntil > :now')
			->setParameter('type', $type)
			->setParameter('now', $now);

		$sameRecipient = [];
		if ($identifier !== null) {
			$sameRecipient[] = 'LOWER(ot.identifier) = LOWER(:identifier)';
			$qb->setParameter('identifier', $identifier);
		}
		if ($owner) {
			$sameRecipient[] = '(ot.objectClass = :objectClass AND ot.objectId = :objectId)';
			$qb->setParameter('objectClass', $objectClass)
				->setParameter('objectId', $objectId);
		}
		$qb->andWhere(implode(' OR ', $sameRecipient));

		if ($exceptId !== null) {
			$qb->andWhere('ot.id != :exceptId')
				->setParameter('exceptId', $exceptId);
		}

		$ids = [];
		foreach ($qb->getQuery()->getArrayResult() as $row) {
			$sameOwner = $owner && $row['objectClass'] === $objectClass && (string) $row['objectId'] === (string) $objectId;
			$sameIdentifier = $identifier !== null && $row['identifier'] !== null && self::isSameIdentifier($row['identifier'], $identifier);
			if ($sameOwner || $sameIdentifier) {
				$ids[] = $row['id'];
			}
		}
		if (!$ids) {
			return;
		}

		$this->em->createQueryBuilder()
			->update(OnetimeToken::class, 'ot')
			->set('ot.validUntil', ':now')
			->where('ot.id IN (:ids)')
			->andWhere('ot.usedAt IS NULL')
			->andWhere('ot.validUntil > :now')
			->setParameter('ids', $ids)
			->setParameter('now', $now)
			->getQuery()
			->execute();
	}

	public static function isSameIdentifier(string $a, string $b): bool
	{
		return strtolower($a) === strtolower($b);
	}

	/**
	 * @throws TooManyTokenAttemptsException
	 */
	private function checkIdentifierLimit(string $identifier, int $maxPerIdentifier): void
	{
		$count = $this->em->createQueryBuilder()
			->select('COUNT(ot.id)')
			->from(OnetimeToken::class, 'ot')
			->where('LOWER(ot.identifier) = LOWER(:identifier)')
			->andWhere('ot.createdAt > :createdAfter')
			->setParameter('identifier', $identifier)
			->setParameter('createdAfter', new DateTimeImmutable(self::CHECK_TIMEFRAME))
			->getQuery()
			->getSingleScalarResult();

		if ($count >= $maxPerIdentifier) {
			throw new TooManyTokenAttemptsException();
		}
	}

	/**
	 * @throws TooManyTokenAttemptsException
	 */
	private function checkTokenLimit(): void
	{
		if (!isset($_SERVER['REMOTE_ADDR'])) {
			return;
		}

		$qb = $this->em->createQueryBuilder();
		$count = $qb->select('COUNT(ot.id)')
			->from(OnetimeToken::class, 'ot')
			->where('ot.ipAddress = :ipAddress')
			->andWhere('ot.createdAt > :createdAfter')
			->andWhere('ot.usedAt IS NULL')
			->setParameter('ipAddress', $_SERVER['REMOTE_ADDR'])
			->setParameter('createdAfter', new DateTimeImmutable(self::CHECK_TIMEFRAME))
			->getQuery()
			->getSingleScalarResult();

		if ($count >= self::MAX_TOKENS_PER_IP) {
			throw new TooManyTokenAttemptsException();
		}
	}
}