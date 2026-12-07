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
use Nette\Security\Resource;

#[Entity]
#[Table(name: "session")]
#[Index(fields: ["token"])]
class StorageEntity
{
	#[Id]
	#[Column]
	#[GeneratedValue]
	protected ?int $id;

	#[Column]
	protected DateTimeImmutable $createdAt;

	#[Column]
	protected string $objectId;
	
	#[Column]
	protected string $objectClass;

	#[Column(unique: true)]
	protected string $token;

	#[Column(nullable: true)]
	protected ?string $context = null;

	#[Column]
	protected DateTimeImmutable $validUntil;

	// 45 = nejdelsi textovy zapis IPv6 (IPv4-mapped), stejne jako AuthLog::$ip a LoginAttempt::$ipAddress
	#[Column(length: 45, nullable: true)]
	protected ?string $ip = null;

	#[Column(nullable: true)]
	protected ?string $userAgent = null;

	#[Column(type: 'json', nullable: true)]
	protected ?array $fraudData = null;

	/** Konec session je ohlášený ($onAuthEvent, auth log) - stará cookie ho už neohlásí znovu */
	#[Column(nullable: true)]
	protected ?DateTimeImmutable $endedAt = null;

	#[Column(type: 'json', nullable: true)]
	protected ?array $metadata = null;

	protected ?string $contextEnum = null;

	public function __construct($objectId, string $token)
	{
		$this->createdAt = new DateTimeImmutable();
		$this->objectId = $objectId;
		$this->token = hash('sha256', $token);
	}

	public function getId(): ?int
	{
		return $this->id;
	}

	public function getCreatedAt(): DateTimeImmutable
	{
		return $this->createdAt;
	}

	public function getObjectId(): string
	{
		return $this->objectId;
	}

	public function getValidUntil(): ?DateTimeImmutable
	{
		return $this->validUntil;
	}

	public function setValidUntil(DateTimeImmutable $validUntil): self
	{
		$this->validUntil = $validUntil;
		return $this;
	}

	public function getEndedAt(): ?DateTimeImmutable
	{
		return $this->endedAt;
	}

	public function end(): self
	{
		$this->validUntil = $this->endedAt = new DateTimeImmutable();
		return $this;
	}

	public function getIp(): ?string
	{
		return $this->ip;
	}

	public function setIp(?string $ip): self
	{
		$this->ip = $ip;
		return $this;
	}

	public function getUserAgent(): ?string
	{
		return $this->userAgent;
	}

	public function setUserAgent(?string $userAgent): self
	{
		$this->userAgent = $userAgent;
		return $this;
	}

	public function setFraudData(string $ip, string $userAgent): self
	{
		$this->fraudData = ['ip' => $ip, 'userAgent' => $userAgent];
		return $this;
	}

	public function getMetadata(): ?array
	{
		return $this->metadata;
	}

	public function setMetadata(?array $metadata): self
	{
		$this->metadata = $metadata;
		return $this;
	}

	public function getContext(): ?string
	{
		return $this->context;
//
//		if (!$this->context) {
//			return $this->context;
//		}
//
//		if ($this->contextEnum === null) {
//			foreach (get_declared_classes() as $_class) {
//				if (in_array(Resource::class, class_implements($_class))) {
//					$this->contextEnum = $_class;
//					return $this->contextEnum::from($this->context);
//				}
//			}
//			throw new \Exception('Class ' . Resource::class . ' not implemented.');
//		}
//		return $this->contextEnum::from($this->context);
	}

	public function setContext(?string $context): static
	{
		$this->context = $context;
		return $this;
	}

	public function getObjectClass(): string
	{
		return $this->objectClass;
	}

	public function setObjectClass(string $objectClass): StorageEntity
	{
		$this->objectClass = $objectClass;
		return $this;
	}
}
