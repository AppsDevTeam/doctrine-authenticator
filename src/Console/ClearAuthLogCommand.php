<?php

declare(strict_types=1);

namespace ADT\DoctrineAuthenticator\Console;

use ADT\DoctrineAuthenticator\AuthLog;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'doctrine-authenticator:clear-auth-log', description: 'Delete auth log records older than the retention period.')]
class ClearAuthLogCommand extends Command
{
	private const int BATCH_SIZE = 10000;

	public function __construct(private readonly EntityManagerInterface $em)
	{
		parent::__construct();
	}

	protected function configure(): void
	{
		$this->addArgument(
			'days',
			InputArgument::OPTIONAL,
			'Deletes auth log records created more than the specified number of days ago.',
			180
		);
	}

	protected function execute(InputInterface $input, OutputInterface $output): int
	{
		// created_at se zapisuje v UTC (DoctrineAuthenticator::writeAuthLog())
		$createdBefore = new DateTimeImmutable('-' . (int) $input->getArgument('days') . ' days', new DateTimeZone('UTC'));

		do {
			$ids = $this->em->createQueryBuilder()
				->select('e.id')
				->from(AuthLog::class, 'e')
				->where('e.createdAt < :createdBefore')
				->setParameter('createdBefore', $createdBefore)
				->setMaxResults(self::BATCH_SIZE)
				->getQuery()
				->getSingleColumnResult();

			if (!$ids) {
				break;
			}

			$this->em->createQueryBuilder()
				->delete(AuthLog::class, 'e')
				->where('e.id IN (:ids)')
				->setParameter('ids', $ids)
				->getQuery()
				->execute();
		} while (count($ids) === self::BATCH_SIZE);

		return self::SUCCESS;
	}
}
