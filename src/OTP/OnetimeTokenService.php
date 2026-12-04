<?php
declare(strict_types=1);

namespace ADT\DoctrineAuthenticator\OTP;

use ADT\DoctrineComponents\Entities\Entity;
use DateTimeImmutable;
use Doctrine\ORM\EntityManagerInterface;
use Nette\Utils\Random;

final class OnetimeTokenService
{
	private const int MAX_TOKENS_PER_IP = 5;
	private const string CHECK_TIMEFRAME = '-15 minutes';

	public function __construct(protected EntityManagerInterface $em)
	{
	}

	/**
	 * $checkLimit counts unused tokens per IP address. Behind a proxy that does not pass the client
	 * address all clients share one REMOTE_ADDR and five requests of anyone block everybody - such
	 * a project turns it off and limits tokens per identifier instead.
	 *
	 * $maxPerIdentifier limits tokens sent to one identifier (e-mail, phone) within the check timeframe,
	 * used ones included: it protects the recipient from flooding and an SMS gateway from costs, which
	 * come with sending, not with using. The identifier is compared by the column collation, so
	 * a differently written address does not get a budget of its own.
	 *
	 * @throws TooManyTokenAttemptsException
	 */
	public function saveToken(OnetimeTokenType $type, DateTimeImmutable $validUntil, ?Entity $entity = null, ?string $identifier = null, int $length = 32, bool $checkLimit = true, ?int $maxPerIdentifier = null): string
	{
		if ($checkLimit) {
			$this->checkTokenLimit();
		}
		if ($maxPerIdentifier !== null && $identifier !== null) {
			$this->checkIdentifierLimit($identifier, $maxPerIdentifier);
		}

		$token = Random::generate($length, '123456789ABCDEFGHJKLMNPQRSTUVWXYZ');

		$onetimeToken = new OnetimeToken();
		$onetimeToken
			->setType($type->value)
			->setValidUntil($validUntil)
			->setObjectClass($entity ? $entity::class : null)
			->setObjectId($entity?->getId())
			->setIdentifier($identifier)
			->setToken(hash('sha256', $token))
			->setIpAddress($_SERVER['REMOTE_ADDR'] ?? null);
		$this->em->persist($onetimeToken);
		$this->em->flush();

		return $token;
	}

	public function findToken(OnetimeTokenType $type, string $token, ?string $identifier = null, bool $markAsUsed = true): ?OnetimeToken
	{
		$hashedToken = hash('sha256', $token);
		$now = new DateTimeImmutable();

		$qb = $this->em->createQueryBuilder();
		$qb->select('ot')
			->from(OnetimeToken::class, 'ot')
			->where('ot.type = :type')
			->andWhere('ot.token = :token')
			->andWhere('ot.validUntil > :now')
			->andWhere('ot.usedAt IS NULL')
			->setParameter('type', $type->value)
			->setParameter('token', $hashedToken)
			->setParameter('now', $now);

		if ($identifier !== null) {
			$qb->andWhere('(ot.identifier = :identifier OR ot.identifier IS NULL)')
				->setParameter('identifier', $identifier);
		} else {
			$qb->andWhere('ot.identifier IS NULL');
		}

		/** @var OnetimeToken|null $onetimeToken */
		$onetimeToken = $qb->getQuery()->getOneOrNullResult();

		// The query compares by the column collation, which on MySQL ignores diacritics and case - a token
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
			->where('ot.identifier = :identifier')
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