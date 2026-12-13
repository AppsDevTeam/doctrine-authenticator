<?php

declare(strict_types=1);

use ADT\DoctrineAuthenticator\AuthLog;
use ADT\DoctrineAuthenticator\Console\ClearAuthLogCommand;
use ADT\DoctrineAuthenticator\Tests\TestAuthenticator;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\NullOutput;
use Tester\Assert;

require __DIR__ . '/bootstrap.php';

test('smaze zaznamy starsi nez retence, novejsi zustanou', function () {
	$dbFile = tempnam(sys_get_temp_dir(), 'authlog') . '.sqlite';
	register_shutdown_function(fn() => @unlink($dbFile));
	$em = TestAuthenticator::createEntityManagerOn($dbFile);

	$meta = $em->getClassMetadata(AuthLog::class);
	$utc = new DateTimeZone('UTC');
	foreach (['old' => '-181 days', 'boundary' => '-179 days', 'new' => '-1 hour'] as $identity => $age) {
		$em->getConnection()->insert($meta->getTableName(), [
			$meta->getColumnName('type') => 'login',
			$meta->getColumnName('identity') => $identity,
			$meta->getColumnName('createdAt') => new DateTimeImmutable($age, $utc)->format('Y-m-d H:i:s'),
		]);
	}

	$command = new ClearAuthLogCommand($em);
	Assert::same(0, $command->run(new ArrayInput([]), new NullOutput));
	Assert::same(['boundary', 'new'], $em->getConnection()->fetchFirstColumn('SELECT identity FROM auth_log ORDER BY id'));

	$command->run(new ArrayInput(['days' => '0']), new NullOutput);
	Assert::same([], $em->getConnection()->fetchFirstColumn('SELECT identity FROM auth_log'));
});
