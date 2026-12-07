<?php

declare(strict_types=1);

namespace ADT\DoctrineAuthenticator\OTP;

use Doctrine\ORM\EntityManagerInterface;
use Nette\Security\AuthenticationException;
use Nette\Security\Authenticator;
use Nette\Security\Authorizator;
use Nette\Security\UserStorage;

/**
 * @method OnetimeTokenAuthenticator getAuthenticator()
 * @method Identity|null getIdentity()
 */
class SecurityUser extends \ADT\DoctrineAuthenticator\SecurityUser
{
	public function __construct(
		EntityManagerInterface $em,
		UserStorage $storage,
		?Authenticator $authenticator = null,
		?Authorizator $authorizator = null,
	)
	{
		parent::__construct($storage, $authenticator, $authorizator);

		$this->onLoggedIn[] = function(SecurityUser $securityUser) use ($em) {
			if (!$onetimeToken = $securityUser->getIdentity()->getOnetimeToken()) {
				return;
			}

			// Atomicky: souběžné requesty se stejným tokenem projdou ověřením všechny, přihlášení dokončí
			// jen ten, kterému se podaří token označit jako použitý. Token mezitím zneplatněný (použitím
			// jiného tokenu příjemce) už nepřihlásí.
			$usedAt = new \DateTimeImmutable();
			$claimed = $em->createQueryBuilder()
				->update(OnetimeToken::class, 'ot')
				->set('ot.usedAt', ':usedAt')
				->where('ot.id = :id')
				->andWhere('ot.usedAt IS NULL')
				->andWhere('ot.validUntil > :usedAt')
				->setParameter('usedAt', $usedAt)
				->setParameter('id', $onetimeToken->getId())
				->getQuery()
				->execute();

			if ($claimed !== 1) {
				$securityUser->logout(true);
				throw new AuthenticationException('One-time token has already been used.');
			}

			$onetimeToken->setUsedAt($usedAt);
			// Služba authenticatoru nese nastavení zneplatnění (setInvalidateOtherTokensCallback())
			$authenticator = $securityUser->getAuthenticator();
			($authenticator instanceof OnetimeTokenAuthenticator ? $authenticator->getOnetimeTokenService() : new OnetimeTokenService($em))
				->invalidateOtherTokens($onetimeToken);
		};
	}
}