<?php

declare(strict_types=1);

namespace ADT\DoctrineAuthenticator;

use DateTimeImmutable;
use Doctrine\ORM\Mapping\Column;
use Doctrine\ORM\Mapping\Entity;
use Doctrine\ORM\Mapping\GeneratedValue;
use Doctrine\ORM\Mapping\Id;
use Doctrine\ORM\Mapping\Index;
use Doctrine\ORM\Mapping\Table;
use Throwable;

#[Entity]
#[Index(fields: ["ipAddress", "createdAt"])]
#[Index(fields: ["username", "createdAt"])]
#[Index(fields: ["username", "ipAddress", "createdAt"])]
#[Index(fields: ["username", "device", "createdAt"])]
class LoginAttempt
{
	private const USERNAME_MAX_LENGTH = 255;
	private const EXCEPTION_MAX_LENGTH = 255;
	private const EXCEPTION_MESSAGE_MAX_LENGTH = 5000;

	#[Id]
	#[Column]
	#[GeneratedValue]
	protected ?int $id = null;

	#[Column(length: 45)]
	protected string $ipAddress;

	#[Column(nullable: true)]
	protected ?string $username = null;

	#[Column(nullable: true)]
	protected ?string $exception = null;

	#[Column(type: 'text', nullable: true)]
	protected ?string $exceptionMessage = null;

	/**
	 * Successful sign-ins are kept too - they mark the pairs (ipAddress, username)
	 * and (device, username) as known-good, which relaxes the throttling for them (see
	 * DoctrineAuthenticator::isTrustedForAccount).
	 */
	#[Column]
	protected bool $successful = false;

	/**
	 * SHA-256 of the trusted device identifier the sign-in came from (see
	 * DoctrineAuthenticator::setTrustedDeviceResolver) - never the identifier itself, it is
	 * a secret like a remember-me token. Set only on successful sign-ins.
	 */
	#[Column(length: 64, nullable: true)]
	protected ?string $device = null;

	/**
	 * Set on the failed attempt that reported the account as locked, see lockKey(). Unique, so of
	 * attempts made at the same time only one reports the lock. It goes away with the attempt.
	 */
	#[Column(length: 64, unique: true, nullable: true)]
	protected ?string $lockKey = null;

	#[Column]
	protected DateTimeImmutable $createdAt;

	/**
	 * @param string|null $device hash of the device identifier, see hashDevice()
	 */
	public function __construct(string $ipAddress, ?string $username = null, ?Throwable $exception = null, bool $successful = false, ?string $device = null)
	{
		$this->ipAddress = $ipAddress;
		$this->successful = $successful;
		$this->device = $device;
		$this->createdAt = new DateTimeImmutable();

		if ($username !== null) {
			$this->username = self::normalizeUsername($username);
		}

		if ($exception !== null) {
			$this->exception = mb_substr($exception::class, 0, self::EXCEPTION_MAX_LENGTH);
			$this->exceptionMessage = $exception->getMessage() !== ''
				? mb_substr($exception->getMessage(), 0, self::EXCEPTION_MESSAGE_MAX_LENGTH)
				: null;
		}
	}

	/**
	 * The form username is stored and looked up in: case-insensitive on every database (on PostgreSQL
	 * `=` is case-sensitive, a capital letter would get a budget of its own) and still indexed.
	 * Only ASCII case is folded, like OnetimeTokenService::isSameIdentifier().
	 *
	 * @internal
	 */
	public static function normalizeUsername(string $username): string
	{
		// An attacker controls the username, so never let its length break the insert.
		return mb_substr(strtolower($username), 0, self::USERNAME_MAX_LENGTH);
	}

	/**
	 * How a trusted device identifier is stored and looked up. A plain hash is enough only
	 * because the identifier has to be a long random secret - a guessable one would be
	 * reversed from a leaked database by trying them all.
	 *
	 * @internal
	 */
	public static function hashDevice(#[\SensitiveParameter] string $deviceId): string
	{
		return hash('sha256', $deviceId);
	}

	/**
	 * Hashed to have the same key on every database, whatever its collation does with the username.
	 *
	 * @internal
	 */
	public static function lockKey(string $username): string
	{
		return hash('sha256', self::normalizeUsername($username));
	}

	public function getId(): ?int
	{
		return $this->id;
	}

	public function getIpAddress(): string
	{
		return $this->ipAddress;
	}

	public function getUsername(): ?string
	{
		return $this->username;
	}

	public function getException(): ?string
	{
		return $this->exception;
	}

	public function getExceptionMessage(): ?string
	{
		return $this->exceptionMessage;
	}

	public function getSuccessful(): bool
	{
		return $this->successful;
	}

	public function getDevice(): ?string
	{
		return $this->device;
	}

	public function getCreatedAt(): DateTimeImmutable
	{
		return $this->createdAt;
	}
}
