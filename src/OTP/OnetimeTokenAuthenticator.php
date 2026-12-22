<?php
declare(strict_types=1);

namespace ADT\DoctrineAuthenticator\OTP;

use ADT\DoctrineAuthenticator\DoctrineAuthenticator;
use ADT\DoctrineAuthenticator\DoctrineAuthenticatorIdentity;
use ADT\DoctrineAuthenticator\TooManyLoginAttemptsException;
use Brick\PhoneNumber\PhoneNumber;
use Brick\PhoneNumber\PhoneNumberParseException;
use DateTimeImmutable;
use Doctrine\ORM\EntityManagerInterface;
use Nette\Http\Request;
use Nette\Security\AuthenticationException;
use Nette\Security\IIdentity;
use Nette\Security\Passwords;
use Nette\Security\UserStorage;
use Nette\Utils\Validators;

/**
 * @template TIdentity of Identity
 * @template TQuery of IdentityQuery
 * @extends DoctrineAuthenticator<TIdentity>
 */
class OnetimeTokenAuthenticator extends DoctrineAuthenticator
{
	/** Hash of a discarded random password with the cost password_hash() uses by default (PHP >= 8.4) */
	private const string DUMMY_PASSWORD_HASH = '$2y$12$3OJ.I10gTHNHV3nCKdRV..5zsRz7aeGtf4A1MZ58VMPswFaPjcVcG';

	public function __construct(
		?string $expiration,
		UserStorage $cookieStorage,
		protected EntityManagerInterface $em,
		Request $httpRequest,
		protected OnetimeTokenService $onetimeTokenService,
		protected IdentityQueryFactory $identityQueryFactory,
	) {
		parent::__construct($expiration, $cookieStorage, $em, $httpRequest);
	}

	public function getOnetimeTokenService(): OnetimeTokenService
	{
		return $this->onetimeTokenService;
	}

	protected function verifyPassword(#[\SensitiveParameter] string $password, string $hash): bool
	{
		return new Passwords()->verify($password, $hash);
	}

	protected function hashOnetimeToken(#[\SensitiveParameter] string $token): string
	{
		return $this->onetimeTokenService->hashToken($token);
	}

	/**
	 * @throws AuthenticationException
	 */
	protected function verifyCredentials(#[\SensitiveParameter] string $user, #[\SensitiveParameter] ?string $password = null, ?string $context = null, array $metadata = []): DoctrineAuthenticatorIdentity
	{
		$onetimeToken = null;
		if (!$password) {
			/** @var OnetimeToken $onetimeToken */
			if (!$onetimeToken = $this->onetimeTokenService->findToken(OnetimeTokenTypeEnum::LOGIN, $user, markAsUsed: false)) {
				throw new AuthenticationException('Token not found.');
			}

			/** @var Identity $identity */
			if (!$identity = $this->em->getRepository($onetimeToken->getObjectClass())->find($onetimeToken->getObjectId())) {
				throw new AuthenticationException("Identity not found for token " . $onetimeToken->getId());
			}

			if (!$this->isIdentityActive($identity)) {
				throw new AuthenticationException('Identity is not active.');
			}
		} else {
			/** @var Identity $identity */
			$identity = $this->findIdentity($user, $context, $metadata);

			// Without a hash the verification ends at once - the response time would tell which accounts exist
			// (CWE-208). The result is thrown away.
			if (!$identity?->getPassword()) {
				$this->verifyPassword($password, self::DUMMY_PASSWORD_HASH);
			}

			if (!$identity) {
				throw new AuthenticationException('Identity ' . $user . ' not found.');
			}

			if (!$this->verifyPassword($password, (string) $identity->getPassword())) {
				$onetimeToken = $this->onetimeTokenService->findToken(OnetimeTokenTypeEnum::LOGIN, $password, $user, markAsUsed: false);

				// findToken() matches tokens without an identifier too (invitation, password recovery,
				// sign in as), so without this check any user's token would sign in as anyone.
				if (!$onetimeToken || !$this->isTokenFor($onetimeToken, $identity)) {
					throw new AuthenticationException('Wrong password for identifier ' . $user);
				}
			}
		}

		$identity->setOnetimeToken($onetimeToken);

		$this->validateIdentity($identity, $context, $metadata);

		if ($password && !$onetimeToken) {
			$this->upgradePasswordHash($identity, $password);
		}

		return $identity;
	}

	/**
	 * A bcrypt hash of a lower cost than password_hash() uses now (10 before PHP 8.4) is replaced while the
	 * password is at hand. Besides being weaker, it verifies faster than DUMMY_PASSWORD_HASH, so the response
	 * time would still tell that the account exists.
	 *
	 * Straight to the column: setPassword() of the project and a flush would report a change of the password
	 * (change log, notifications) that nobody made.
	 */
	private function upgradePasswordHash(Identity $identity, #[\SensitiveParameter] string $password): void
	{
		$oldHash = (string) $identity->getPassword();
		$info = password_get_info($oldHash);
		if ($info['algo'] !== PASSWORD_BCRYPT || $info['options']['cost'] >= PASSWORD_BCRYPT_DEFAULT_COST) {
			return;
		}

		// An overridden verifyPassword() may accept something else than the password of the hash
		// (a universal password, a peppered one) - that must not become the user's password
		if (!password_verify($password, $oldHash)) {
			return;
		}

		$classMetadata = $this->em->getClassMetadata($identity::class);
		if (!$classMetadata->hasField('password') || $classMetadata->getFieldValue($identity, 'password') !== $oldHash) {
			return;
		}

		$newHash = password_hash($password, PASSWORD_BCRYPT);
		$id = $classMetadata->getSingleIdentifierFieldName();

		// The old hash in the condition - a password changed in the meantime must not be overwritten
		$updated = $this->em->createQueryBuilder()
			->update($classMetadata->getName(), 'i')
			->set('i.password', ':newHash')
			->where('i.' . $id . ' = :id')
			->andWhere('i.password = :oldHash')
			->setParameter('newHash', $newHash)
			->setParameter('id', $classMetadata->getFieldValue($identity, $id))
			->setParameter('oldHash', $oldHash)
			->getQuery()
			->execute();

		if ($updated) {
			$classMetadata->setFieldValue($identity, 'password', $newHash);
			$this->em->getUnitOfWork()->setOriginalEntityProperty(spl_object_id($identity), 'password', $newHash);
		}
	}

	/**
	 * Checks a one-time token outside of sign-in - typically a code proving a contact (verify e-mail,
	 * phone number) before registration or its change - against the same throttling as sign-in, under
	 * the identifier as the login name. A short code would otherwise have a guessing budget of its own
	 * next to the sign-in one. A wrong token counts as a failed sign-in attempt of $identifier.
	 *
	 * Only a token bound to the identifier proves it - findToken() matches tokens without an identifier
	 * too (invitation, password recovery), and those say nothing about the contact.
	 *
	 * @throws TooManyLoginAttemptsException
	 */
	public function verifyToken(OnetimeTokenType $type, #[\SensitiveParameter] string $token, string $identifier, bool $markAsUsed = true): ?OnetimeToken
	{
		$this->checkLoginAttempts($identifier);

		$onetimeToken = $this->onetimeTokenService->findToken($type, $token, $identifier, markAsUsed: false);
		if (!$onetimeToken || $onetimeToken->getIdentifier() === null) {
			$this->recordFailedLoginAttempt($identifier, new AuthenticationException('Wrong one-time token for identifier ' . $identifier));
			return null;
		}

		if ($markAsUsed) {
			$onetimeToken->setUsedAt(new DateTimeImmutable());
			$this->em->flush();
			$this->onetimeTokenService->invalidateOtherTokens($onetimeToken);
		}

		return $onetimeToken;
	}

	/**
	 * A token typed as the password must belong to the identity, or, without an owner,
	 * be bound to the identifier it was found by.
	 */
	protected function isTokenFor(OnetimeToken $onetimeToken, Identity $identity): bool
	{
		$objectClass = $onetimeToken->getObjectClass();
		if ($objectClass === null || $onetimeToken->getObjectId() === null) {
			return $onetimeToken->getIdentifier() !== null;
		}

		// the token may have been saved from a Doctrine proxy, its class name is resolved to the entity
		$entityClass = $this->em->getClassMetadata($objectClass)->getName();

		return $identity instanceof $entityClass
			&& (string) $onetimeToken->getObjectId() === (string) $identity->getId();
	}

	/**
	 * Tokens owned by the identity and tokens without an owner sent to its contacts - a token owned
	 * by another identity or object stays even when it was sent to the same contact.
	 */
	protected function eraseOnetimeTokens(DoctrineAuthenticatorIdentity $identity, array $contacts): array
	{
		$identityClass = $this->resolveEntityClass($identity::class);

		$qb = $this->em->createQueryBuilder()
			->select('ot.id', 'ot.token', 'ot.objectClass', 'ot.objectId', 'ot.identifier')
			->from(OnetimeToken::class, 'ot')
			->where('ot.objectId = :objectId')
			->setParameter('objectId', $identity->getId());
		if ($contacts) {
			$qb->orWhere('LOWER(ot.identifier) IN (:contacts)')
				->setParameter('contacts', array_values(array_unique(array_map('mb_strtolower', $contacts))));
		}

		$ids = [];
		$loginNames = [];
		foreach ($qb->getQuery()->getArrayResult() as $row) {
			if ($row['objectId'] !== null) {
				$erase = (string) $row['objectId'] === $identity->getAuthObjectId() && $this->isObjectOf($row['objectClass'], $identityClass);
			} else {
				$erase = $row['identifier'] !== null && array_filter($contacts, fn(string $contact) => OnetimeTokenService::isSameIdentifier($contact, $row['identifier']));
			}
			if (!$erase) {
				continue;
			}
			$ids[] = $row['id'];
			$loginNames[] = 'token:' . $row['token'];
		}
		$this->deleteByIds(OnetimeToken::class, $ids);

		return $loginNames;
	}

	/** @param TQuery $query */
	protected function initQueryObject(IdentityQuery $query, UserTypeEnum $userType, ?string $context = null, array $metadata = []): void
	{
	}

	public function findIdentity(string $identifier, ?string $context = null, array $metadata = []): ?IIdentity
	{
		$identityQuery = $this->identityQueryFactory->create()
			->byContext($context);

		if ($this->validatePhoneNumber($identifier)) {
			$identityQuery->byPhoneNumber($identifier);
			$userType = UserTypeEnum::PHONE;
		} elseif (Validators::isEmail($identifier)) {
			$identityQuery->byEmail($identifier);
			$userType = UserTypeEnum::EMAIL;
		} else {
			$identityQuery->byUsername($identifier);
			$userType = UserTypeEnum::USERNAME;
		}

		$this->initQueryObject($identityQuery, $userType, $context, $metadata);

		/** @var Identity $identity */
		$identity = $identityQuery->fetchOneOrNull();

		return $identity;
	}

	/** @param TIdentity $identity */
	protected function validateIdentity(Identity $identity, ?string $context = null, array $metadata = []): void
	{
	}

	protected function validatePhoneNumber(string $phoneNumber): bool
	{
		try {
			if (!PhoneNumber::parse($phoneNumber)->isValidNumber()) {
				return false;
			}
		} catch (PhoneNumberParseException) {
			return false;
		}
		return true;
	}
}
