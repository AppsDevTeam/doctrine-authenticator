# Doctrine Authenticator

- Allows you to use a Doctrine entity as a Nette identity
- Uses cookies instead of PHP sessions
- Saves IP address and User-Agent header for better abuse detection
- Detects an invalid token and call onInvalidToken callback to log and prevent possible abuse
- Invalidates token on different User-Agent header and IP address when fraudDetection is enabled and call onFraudDetection callback to log and prevent possible abuse

## Install

```
composer require adt/doctrine-authenticator
```

## Configuration

### 1) Neon configuration

```neon
services:
	security.user: App\Model\Security\SecurityUser
	security.userStorage: Nette\Bridges\SecurityHttp\CookieStorage
	security.authenticator:
		factory: App\Model\Security\Authenticator(expiration: '14 days')
		setup:
			- setFraudDetection(true) # you can disable it for automatic tests for example
			- setAuthLog(true) # operational auth_log table, see "Auth log" below
```

Add new mapping via attributes like this (if you are using nettrine):

```neon
nettrine.orm.attributes:
	mapping:
		ADT\DoctrineAuthenticator: %appDir%/../vendor/adt/doctrine-authenticator/src
```

or via annotations:

```neon
nettrine.orm.annotations:
	mapping:
		ADT\DoctrineAuthenticator: %appDir%/../vendor/adt/doctrine-authenticator/src
```

### 2) Create a Identity entity implementing ADT\DoctrineAuthenticator\DoctrineAuthenticatorIdentity

and adjust to your needs.

```php
<?php

namespace App\Model\Entities;

use ADT\DoctrineAuthenticator\DoctrineAuthenticatorIdentity;
use Doctrine\ORM\Mapping\Column;
use Doctrine\ORM\Mapping\Entity;
use Doctrine\ORM\Mapping\GeneratedValue;
use Doctrine\ORM\Mapping\Id;

/** @Entity */
#[Entity]
class Identity implements DoctrineAuthenticatorIdentity
{
	/**
	 * @Id
	 * @Column
	 * @GeneratedValue
	 */
	#[Id]
	#[Column]
	#[GeneratedValue]
	protected ?int $id;

	public function getId(): int
	{
		return $this->id;
	}

	public function __clone()
	{
		$this->id = null;
	}
	


	/** @Column(unique=true) */
	#[Column(unique: true)]
	protected string $email;

	/** @Column */
	#[Column]
	protected string $password;

	public function getEmail(): string
	{
		return $this->email;
	}

	public function setEmail(string $email): self
	{
		$this->email = $email;
		return $this;
	}

	public function getPassword(): string
	{
		return $this->password;
	}

	public function setPassword(string $password): self
	{
		$this->password = $password;
		return $this;
	}

	
	
	public function getRoles(): array
	{
		return [];
	}

	public function getAuthObjectId(): string
	{
		return (string) $this->getId();
	}
}
```

### 3) Create a SecurityUser service extending ADT\DoctrineAuthenticator\SecurityUser

```php
<?php

namespace App\Model\Security;

use App\Model\Entities\Identity;

/**
 * @method Identity getIdentity()
 */
class SecurityUser extends \ADT\DoctrineAuthenticator\SecurityUser
{

}
```

### 4) Create Authenticator extending ADT\DoctrineAuthenticator\DoctrineAuthenticator

and adjust methods `authenticate` and `getIdentity` to your needs. 

```php
<?php

namespace App\Model\Security;

use ADT\DoctrineAuthenticator\DoctrineAuthenticator;
use App\Model\Entities\Identity;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\Configuration;
use Doctrine\ORM\EntityManagerInterface;
use Nette\Bridges\SecurityHttp\CookieStorage;
use Nette\Http\Request;
use Nette\Security\AuthenticationException;
use Nette\Security\IIdentity;
use Nette\Security\Passwords;

class Authenticator extends DoctrineAuthenticator
{
	public function __construct(
		string $expiration,
		CookieStorage $cookieStorage,
		Connection $connection,
		Configuration $configuration,
		Request $httpRequest,
		protected readonly EntityManagerInterface $em,
	) {
		parent::__construct($expiration, $cookieStorage, $connection, $configuration, $httpRequest);
		
		$this->onInvalidToken = function(string $token) {
			// log probable fraud
		};
	}

	public function authenticate(string $user, string $password): IIdentity
	{
		/** @var Identity $identity */
		if (! $identity = $this->em->getRepository(Identity::class)->findOneBy(['email' => $user])) {
			throw new AuthenticationException('Identity not found!');
		}

		if (!(new Passwords())->verify($password, $identity->getPassword())) {
			throw new AuthenticationException('Incorrect password!');
		}

		return $identity;
	}

	public function getIdentity($id): IIdentity
	{
		return $this->em->getRepository(Identity::class)->find($id);
	}
}
```

The example ends at once for an unknown name, so the response time tells which accounts exist.
`OnetimeTokenAuthenticator` verifies the password against a dummy hash in that case; an authenticator with its
own `verifyCredentials()` has to do the same. The dummy hash has the default cost of PHP 8.4 (bcrypt, 12);
a stored bcrypt hash of a lower cost answers sooner, so `OnetimeTokenAuthenticator` replaces it on the next
sign-in with the password (the mapped field `password`, without entity events). Accounts that have not signed
in since keep the old hash.

For static analysis, name the identity class (and with `OnetimeTokenAuthenticator` also the identity query)
so that hooks like `initIdentity()`, `initQueryObject()` and `validateIdentity()` receive the project's types:

```php
/** @extends DoctrineAuthenticator<Identity> */
class Authenticator extends DoctrineAuthenticator

/** @extends OnetimeTokenAuthenticator<Identity, IdentityQuery> */
class Authenticator extends OnetimeTokenAuthenticator
```

### 5) Generate migrations

for example like this:

```bash
php bin/console migrations:diff
```

## Usage

Just call `login` on security user as you are used to:

```php
$this->securityUser->login($email, $password);
```

## Sliding expiration

Each request with a valid token extends it to `now + expiration`. The new expiration is
written only once it would move by at least `DoctrineAuthenticator::TOKEN_REFRESH_INTERVAL`
(60 seconds) - otherwise every AJAX request or poll would write the `session` row (on a Galera
cluster replicated to all nodes) just to move it by a few seconds. Unchanged IP and User-Agent
are not written either, so most requests do not write at all.

## Country-based fraud detection

The default fraud detection kills a session when both the IP and the
User-Agent change at once. An attacker who stole the session token can
trivially copy the User-Agent, so you can additionally bind the session to
a country: any IP change within one country is allowed (mobile networks,
CGNAT), moving to a different country kills the session even with a matching
User-Agent.

```neon
setup:
    - setCountryFraudDetection('/geoip/GeoLite2-Country.mmdb')
```

Requires `composer require geoip2/geoip2` and a MaxMind Country database.
The recommended way to provide and refresh the `.mmdb` file is the official
[geoipupdate](https://github.com/maxmind/geoipupdate) container writing into
a volume mounted read-only into the application container (MaxMind licensing
does not allow bundling the file, and it goes stale - updates are published
twice a week).

The check fails open: an unresolvable IP or a missing/unreadable database
never kills a session, it only disables the country rule (the IP+User-Agent
rule still applies). Detected frauds are recorded in the auth log with reason
`country changed (CZ -> US)`.

## Login attempt throttling

```neon
setup:
    - setLoginAttemptProtection(5, '-15 minutes', maxAccountAttempts: 10, maxSprayedAccounts: 20)
```

Upgrading an existing installation needs a migration - `login_attempt` gained
a `successful` column (default `0`, every existing row is a failure) and two
indexes on `username`, later a nullable `device` column and an index
(`username`, `device`, `createdAt`) for [trusted devices](#trusted-devices), and
a nullable unique `lockKey` column for the
[lock notification](#account-lock-notification-and-unlock).

Failed sign-ins are counted in `login_attempt` over a sliding window. Three
independent counters, because no single key covers both threat models:

| counter | argument | what it stops |
|---|---|---|
| (IP, account) | `$maxAttempts` | ordinary guessing from one address |
| account, all IPs | `$maxAccountAttempts` (default `2 * $maxAttempts`) | distributed guessing - rotating source IPs no longer buys a fresh budget against the same account (CWE-307) |
| distinct accounts per IP | `$maxSprayedAccounts` (default off) | password spraying, which neither counter above sees |

The first counter is deliberately narrower than a plain per-IP counter:
behind one NAT - a venue full of terminals, an office - a single mistyped
password must not lock out everybody sharing that address.

Spray detection would hit those same shared addresses, so its budget is not
a flat number: it is `$maxSprayedAccounts` **plus the number of accounts that
address has successfully signed in** within `$trustedIpPeriod`. A venue with
a hundred terminals therefore carries a budget of a hundred-odd on its own,
while an address an attacker rented this morning gets the bare
`$maxSprayedAccounts` - no hand-kept IP whitelist to go stale.

Note it counts accounts *failed* on, so a venue signing in normally never
moves the counter at all, however many terminals it has.

### Known-good addresses

An account-wide counter makes a targeted lockout DoS possible - anyone who
knows an email address can burn that account's budget. It is blunted by
remembering where the account has successfully signed in from: a successful
sign-in stores a `successful` row for the pair (IP, account), kept for
`$trustedIpPeriod` (30 days). For such a pair:

- the account-wide counter does not apply at all
- the (IP, account) budget is multiplied by `$trustedIpMultiplier` (4)

So a legitimate user on a machine they have used before keeps getting in
while an attacker elsewhere is stopped. Nothing locks an account
persistently - every counter is a sliding window, and a successful sign-in
clears that account's failed attempts, so a few typos are never carried over
into the next sign-in.

The marker row is refreshed in place, so a pair costs one row however often
it signs in, and markers past `$trustedIpPeriod` are dropped on the way.

A device on mobile data changes its address all the time and never gets here -
see [Trusted devices](#trusted-devices).

Rejected attempts are recorded too (for the audit trail) but never counted -
otherwise each blocked request would move the window and keep the account
locked out for as long as the requests keep coming. Blocked attempts surface
in the auth log as `login_blocked`.

### Trusted devices

```php
$authenticator->setTrustedDeviceResolver(
	fn(array $metadata): ?string => $metadata['deviceId'] ?? null,
);

$this->securityUser->login($email, $password, null, ['deviceId' => $deviceId]); // context, metadata of authenticate()
```

The resolver gets the `$metadata` passed to `authenticate()` and returns an
identifier of the device, or `null` when the sign-in does not come from one it
knows (default: no resolver, nothing changes). A successful sign-in then marks
(device, account) known-good next to (IP, account), and either of them relaxes
the counters the same way: the account-wide counter does not apply and the
(IP, account) budget is multiplied. A phone that signed in yesterday on Wi-Fi
keeps getting in today on mobile data, from an address it has never used.

The identifier **must be a secret**: a long random value the device generates
once and keeps (in the app's secure storage, a long-lived `HttpOnly` cookie),
like a remember-me token. Never a serial number, IMEI, hardware or advertising
id, User-Agent or anything else that can be guessed or read off the device by
somebody else. Claiming a trusted device skips the account-wide counter from
*any* address - with a guessable identifier an attacker claims it, rotates
addresses and gets the multiplied (IP, account) budget on each of them, which
is exactly the distributed guessing the account-wide counter is there to stop.
Treat a device identifier that may have leaked like a leaked token: issue a new
one.

Only `hash('sha256', $deviceId)` is stored (`login_attempt.device`), never the
identifier itself: `authenticate()` drops it from the `$metadata` before they are
saved with the session and written to the auth log. It is found by its value, so
pass it in `$metadata` exactly as the resolver returns it - a resolver that
derives the identifier (decodes, joins, trims) leaves the original value in the
stored metadata. For the same reason `clearIdentity($objectId, $metadata)` cannot
look a session up by it. A plain hash is enough only because the identifier is long
and random; a guessable one would be reversed from a leaked database by trying
them all.

One marker row per (IP, account, device), refreshed in place like the
address markers. Failed attempts are counted the same as before - an unknown
device, or none, counts into every counter.

`getLoginThrottleStatus($username, $metadata)` resolves the device from
`$metadata`; without it, it uses the device of the last `authenticate()` call
in this request, so the status read after a failed sign-in is what that
sign-in was judged by.

### Account lock: notification and unlock

When the account-wide counter is exhausted, the account is *locked* - nobody
gets in except from a known-good address or device. Three things around it:

```php
$authenticator->onAccountLocked[] = function (string $username, LoginThrottleStatus $status, ?string $context) {
	// e-mail the owner: someone is guessing your password; sign in from your
	// own device, or reset the password to unlock now
};

$authenticator->isAccountLocked($email);  // bool - for an admin list of accounts
$authenticator->unlockAccount($email);    // "Unlock" button, and after a password reset
```

- `$onAccountLocked` fires on the counted failed attempt that exhausts
  `$maxAccountAttempts`, after the transaction recording it commits - exactly
  once, also when several attempts reach the limit at the same moment. Attempts
  refused afterwards are not counted and do not fire it again. After
  a successful sign-in or `unlockAccount()` the next lock fires again; without
  them at most once per window, so an attacker who keeps the account at its
  limit does not flood the owner with e-mails. It never fires for the
  (IP, account) counter - that only stops the guessing address, the owner
  elsewhere is not affected - nor for the spray counter. `$status` is the
  account-wide counter alone: `blockedUntil` is when the account opens again by
  itself. The auth log records it as `account_locked`.
- `$username` is whatever was typed into the form: the account may not exist, so
  look it up before sending anything, and for a sign-in by a one-time token it is
  `token:<hash>`. An exception thrown by a listener replaces the one about the
  wrong password - send e-mails through a queue.
- `isAccountLocked()` reads the account-wide counter alone, independent of the
  address and device of whoever asks - an administrator signed in from the
  owner's office must not see a locked account as open.
- `unlockAccount()` deletes the account's counted failed attempts from every
  address; known-good markers stay, and so do attempts refused by the
  throttling (they were never counted). Recorded as `account_unlocked` when the
  account was locked. Call it from the administration, and after a password
  reset by e-mail: following the link proves the mailbox, which is what the lock is waiting for. A successful
  sign-in clears the failed attempts as before.

### Targeted lockout

The account-wide counter is what lets anybody who knows an e-mail address keep
its owner out, by failing on purpose from rotating addresses. The design keeps
the owner in:

1. **Known-good address or device** - the account-wide counter does not apply
   to them at all, so the owner on their usual computer, or their phone on any
   network, signs in normally while the account is locked for everybody else.
   The attacker cannot get that trust without signing in, and cannot claim a
   device without its secret identifier.
2. **Password reset unlocks** - an owner on a new device resets the password by
   e-mail, the project calls `unlockAccount()` and the owner signs in. The
   attacker can lock the account again, but the sign-in that follows marks the
   owner's address and device known-good, so from then on it does not reach
   them.
3. **Nothing is permanent** - the lock ends by itself once the window slides
   past the attempts, and blocked attempts do not extend it.
4. **The owner is told** - `$onAccountLocked` lets the project say what is
   happening and how to get in, instead of a sign-in form that just keeps
   failing.

### Recommended configuration

PCI DSS 4.0 requirement 8.3.4 asks to lock a user ID after no more than 10
invalid attempts for at least 30 minutes or until the identity is confirmed:

```neon
setup:
    - setLoginAttemptProtection(5, '-30 minutes', maxAccountAttempts: 10, maxSprayedAccounts: 20, trustedIpMultiplier: 2)
    - setTrustedDeviceResolver(...)
```

- `maxAccountAttempts: 10` over a 30-minute window: no more than 10 guesses
  against one account fit into any 30 minutes from addresses and devices that
  have not signed it in, however many of them there are.
- `trustedIpMultiplier: 2` keeps the budget of a known-good address or device at
  `5 * 2 = 10` as well - the default multiplier (4) would give it 20. A trusted
  device gets it on each address it comes from, which is why its identifier has
  to be a secret.
- The lock is a sliding window, not a timer started by the tenth attempt: the
  account opens once the oldest of the counted attempts is 30 minutes old - right
  after a burst that is the full 30 minutes, after attempts spread over the
  window sooner, and the next attempt locks it again. "Until the identity is
  confirmed" is the password reset with `unlockAccount()`.

### Telling the user

`TooManyLoginAttemptsException` extends `AuthenticationException`, so a form
that catches the parent shows the same "invalid credentials" it showed on the
first typo: the user cannot tell that anything changed, let alone when it ends.
`getLoginThrottleStatus()` exposes what the counters know, so the form can say
it:

```php
$status = $authenticator->getLoginThrottleStatus($email); // or ($email, $metadata), see Trusted devices

$status->remainingAttempts;  // ?int - attempts left, null when throttling is off
$status->blocked;            // bool - is sign-in being refused right now?
$status->blockedUntil;       // ?DateTimeImmutable - when it works again, null if unknown
$status->isBlocked();        // === $status->blocked
```

`blockedUntil` is deliberately not what `isBlocked()` reads. Whether to refuse
a sign-in must not depend on whether the unblock moment could also be worked
out - that is a second query, and if it came back empty the throttling would
open exactly when it is supposed to hold. A caller that shows the time has to
handle `blocked` without `blockedUntil`.

It is the same code that decides whether to refuse a sign-in, not a second
copy of the counters - a caller computing "one attempt left" on its own would
drift from what is enforced and promise an attempt that no longer exists.

Remaining attempts are the minimum over the counters, the unblock time their
maximum: a sign-in is refused while *any* counter is over its limit, so the
user is let back in only by the one that expires last. The spray counter joins
in only once it actually blocks - it counts distinct accounts, not attempts
against this one, so a partial count would be a meaningless remainder.

Call it *after* the failed `authenticate()`, so the attempt that just failed is
already counted.

## Auth log (operational)

With `setAuthLog(true)` the authenticator records every authentication event in
the `auth_log` table:

| type | when |
|---|---|
| `login` | successful login (written in the same transaction as the session row) |
| `login_failed` | failed login - records the entered identity and the exception class |
| `login_blocked` | attempt rejected by the login-attempt protection |
| `account_locked` | a failed login exhausted the account-wide budget of the login-attempt protection (`$onAccountLocked`) |
| `account_unlocked` | `unlockAccount()` unlocked a locked account |
| `logout` | session invalidated via `clearIdentity()` / `clearSession()`; ended on wake-up with a reason: `identity is not active`, `absolute expiration`, or `expiration` (sliding expiration passed - recorded once, by the first request that comes with the expired cookie) |
| `fraud_detected` | session killed because IP and User-Agent both changed |
| `invalid_token` | cookie token not found (metadata contains its sha256 for correlation with `session.token`) |

Rows are inserted through the DBAL connection (no ORM events, no unit of work)
and are never updated. Passwords or other credentials are never recorded. Times
are always in UTC, so the records line up with other logs.

**This is an operational log, not an audit trail.** It answers "who signed in,
when and from where" for support and diagnostics, and it is meant to be readable
from the project's admin. An audit trail has to live outside the application, so
that nobody who reaches the application can rewrite the record of what they did
there - build that separately from `$onAuthEvent`.

Having both is a deliberate choice, not an accident: two copies of the same event
with different retention and a different set of readers. Just make sure the
project's logging policy says so - a document claiming audit records are
unreachable from the application is not true of this table.

The table grows until someone prunes it; retention is up to the project - see
[Clearing old auth log records](#clearing-old-auth-log-records).

## Erasing an identity's data

Deleting or anonymizing an account (GDPR erasure) has to cover what the library keeps as well -
sessions (IP, User-Agent), the auth log, `login_attempt` (the login name in lower case, IP) and one-time
tokens (the contact they were sent to):

```php
$this->securityUser->logout(true); // when the user deletes their own account

$this->em->wrapInTransaction(function () use ($identity) {
	$this->authenticator->eraseIdentityData($identity, [$identity->getEmail(), $identity->getPhoneNumber()]);
	$this->em->remove($identity); // or anonymize it
});
```

- Deletes the identity's sessions (they end right away) and auth log rows, the auth log rows and
  `login_attempt` rows under its contacts, and with `OnetimeTokenAuthenticator` its one-time tokens
  and tokens sent to its contacts, including sign-in attempts recorded under their hash.
- Rows are deleted, not anonymized: the library's tables are operational data, nothing in them
  is worth keeping without the person. A project that has to keep security events for longer
  keeps them in its own audit trail via `$onAuthEvent`.
- Contacts are every login name and address the identity used (e-mail, phone number, username).
  They are matched exactly, only ASCII case is ignored - records of a look-alike contact of
  somebody else stay. Case variants are found on every database (`LOWER()`), not only through
  a case-insensitive column collation.
- A contact is not bound to a context (or to an identity): `login_attempt` rows, failed sign-ins
  in the auth log and tokens without an owner under the contact are deleted for every identity
  that shares it, e.g. the same e-mail in another context loses its pending codes sent there and
  its failed sign-in attempts. Rows that have an owner - auth log rows and tokens of another
  identity or object - stay. A project that does not want that passes only the contacts no other
  identity uses.
- It runs in a transaction on the project's connection, so within the project's transaction
  it commits or rolls back together with deleting the identity. Call it **before** `remove()`
  and flush - its records are found by its id, an identity without one throws
  `InvalidArgumentException` - and **after** signing the identity out - a sign-out
  afterwards writes a new auth log row, and inside the transaction it waits for the rows locked
  by the erasure (the authenticator writes over its own connection).

## Clearing expired sessions

Register the extension, which registers the console command:

```neon
extensions:
	doctrineAuthenticator: ADT\DoctrineAuthenticator\DI\DoctrineAuthenticatorExtension
```

It deletes sessions whose `validUntil` is older than the given number of days
(defaults to 365 days, i.e. one year):

```bash
# delete sessions expired more than a year ago (default)
php bin/console doctrine-authenticator:clear-expired-sessions

# delete sessions expired more than 30 days ago
php bin/console doctrine-authenticator:clear-expired-sessions 30
```

Run it periodically (e.g. via cron) to keep the `session` table clean.

A session that expires and is never used again is deleted without a `logout` event -
the expiration is only recorded when the expired cookie comes back.

## Clearing old auth log records

The extension also registers a command that deletes auth log records created more
than the given number of days ago (defaults to 180 days, i.e. six months):

```bash
# delete records older than 180 days (default)
php bin/console doctrine-authenticator:clear-auth-log

# delete records older than 13 months
php bin/console doctrine-authenticator:clear-auth-log 395
```

Run it periodically (e.g. via cron) with the retention from the project's logging policy.
A project that purges logs some other way (e.g. `fancyadmin:purge-logs`) does not need it.

## Upgrading

### Trusted devices, account lock notification and unlock

New, all optional - without them the throttling behaves as before:

- `setTrustedDeviceResolver()` - a device that signed in successfully is known-good like an
  address, see [Trusted devices](#trusted-devices).
- `$onAccountLocked`, `isAccountLocked()`, `unlockAccount()` - see
  [Account lock: notification and unlock](#account-lock-notification-and-unlock). New auth log
  types `account_locked` and `account_unlocked` (`DoctrineAuthenticator::TYPE_ACCOUNT_LOCKED`,
  `TYPE_ACCOUNT_UNLOCKED`) - a listener on `$onAuthEvent` that handles a fixed list of types
  should know them.
- `getLoginThrottleStatus()` takes optional `$metadata`.

Generate a migration, or add (column names depend on the naming strategy):

```sql
ALTER TABLE login_attempt ADD device VARCHAR(64) DEFAULT NULL, ADD lockKey VARCHAR(64) DEFAULT NULL;
CREATE INDEX IDX_8C11C1BF85E067792FB68E86CA693C ON login_attempt (username, device, createdAt);
CREATE UNIQUE INDEX UNIQ_8C11C1B57F10DA4 ON login_attempt (lockKey);
```

### Login names and identifiers ignore case on every database

MySQL compares `login_attempt.username` and `onetime_token.identifier` by a case-insensitive
column collation, PostgreSQL does not: there `User@example.com` had a throttling budget of its
own next to `user@example.com`, a code sent to `user@example.com` did not sign in a user who
typed a capital letter, and the limit per identifier did not count it.

- `login_attempt.username` is stored with ASCII letters in lower case
  (`LoginAttempt::normalizeUsername()`) and looked up the same way, so the `username` indexes
  keep working on every database. On PostgreSQL, rows written before the upgrade in another
  case are not counted any more - failed attempts age out of the window, a known-good address
  is trusted again after the next sign-in.
- One-time tokens compare `LOWER(identifier) = LOWER(:identifier)`; the exact check in PHP
  (`isSameIdentifier()`, only ASCII case) stays.
- `eraseIdentityData()` finds contacts in `auth_log`, `login_attempt` and `onetime_token`
  with `LOWER()` as well.

No migration needed.

### One-time tokens can be hashed with a secret key

`onetime_token.token` holds a plain SHA-256 of the token. For a long token (32 characters, the
default) that is enough, but a short code - a few characters sent by SMS or e-mail - has so few
combinations that its hash from a leaked database or backup is reversed by trying them all.
Optional: set a key and tokens are stored as HMAC-SHA256 with it.

```neon
decorator:
	ADT\DoctrineAuthenticator\OTP\OnetimeTokenService:
		setup:
			- setHashKey(%onetimeTokenHashKey%)
```

The `decorator` section adds the call to the service the project already registers (e.g.
`- ADT\DoctrineAuthenticator\OTP\OnetimeTokenService` under `services`), whatever its name; do not
register a second one.

- The key belongs with the other secrets (environment, SOPS), never in the database or the
  repository, and must be at least 32 characters (e.g. `openssl rand -hex 32`).
- Without a key nothing changes. With it, tokens saved before keep working until they expire -
  `findToken()` looks a token up by both the keyed and the plain hash, no migration needed.
- Changing the key later invalidates all tokens saved with the previous one (users request a
  new code or link).
- `OnetimeTokenAuthenticator` writes the same keyed hash to `login_attempt` and the auth log
  for a sign-in with a token (`token:<hash>`), so those records are not a way around the key either
  and still correlate with `onetime_token.token`.
- Session tokens (`session.token`, `invalid_token` in the auth log) stay plain SHA-256: they are
  32 random characters, far beyond trying them all, and a keyed hash would log everybody out.

### A one-time token typed as the password signs in only its owner

`OnetimeTokenAuthenticator` accepts a `LOGIN` token in the password field (e.g. a
code sent to the user). It used to look the token up by the entered identifier
**or without one**, and never checked whom the token belongs to. Tokens from
invitation, password recovery and "sign in as" links have no identifier, so any
valid token - including one an attacker got from their own registration e-mail -
signed in as any e-mail address typed next to it. The token now has to belong to
the identity found by the identifier (`objectClass` and `objectId`, a Doctrine
proxy class name is resolved to the entity), a token without an owner has to be
bound to that identifier (`OnetimeTokenAuthenticator::isTokenFor()`), otherwise the sign-in fails as a
wrong password. Links with `?token=` are not affected. Projects should upgrade and
check their `session` table for sessions created with a token of another identity.

### A token bound to an identifier is valid only for the same identifier

`OnetimeTokenService::findToken()` looked a token up by `identifier = :identifier`, which MySQL
compares by the column collation - ignoring diacritics and case. A code sent to
`user@gmáil.com` (a look-alike domain registered by an attacker) then proved, or signed in
as, `user@gmail.com`. A token bound to an identifier is now returned only for the same
identifier (`OnetimeTokenService::isSameIdentifier()`, only ASCII case is ignored). Projects
that send a code should also send it to the contact stored with the identity, not to the
one the caller typed.

New, both optional:

- `saveToken(..., maxPerIdentifier: 5)` limits codes sent to one identifier within the check
  timeframe (15 minutes), used ones included. The limit per IP (`checkLimit`) blocks everyone
  when the application sees one address for all clients (a proxy that does not pass the
  client address); such a project can turn it off and limit per identifier instead.
- `OnetimeTokenAuthenticator::verifyToken()` checks a code outside of sign-in (verifying an
  e-mail or phone number) against the [login attempt throttling](#login-attempt-throttling)
  under the identifier, so a short code has no guessing budget next to the sign-in one.
  Only a token bound to the identifier proves it; a wrong one counts as a failed sign-in.

### Sliding expiration is recorded as `logout`

A request with a session whose sliding expiration has passed now dispatches `logout` with
reason `expiration` (`$onAuthEvent`, auth log), like the other ways a session ends. The new
nullable column `session.endedAt` marks a session whose end has been recorded, so the same
expired cookie sent again (parallel requests, a client ignoring the cleared cookie) does not
record it again, and the cookie of a session ended by logout or fraud detection does not record
a second end. Generate a migration and mark sessions that had already ended before the upgrade
(column names depend on the naming strategy):

```sql
ALTER TABLE session ADD endedAt DATETIME DEFAULT NULL;
UPDATE session SET endedAt = validUntil WHERE validUntil < NOW();
```

### A used token can invalidate the other tokens of its recipient

Off by default (2.18.0 did it always). Turned on by a callback that gets the used token and
returns whether to invalidate - the project decides per token type, or reads a setting:

```php
$onetimeTokenService->setInvalidateOtherTokensCallback(
	fn(OnetimeToken $token): bool => $token->getType() === OnetimeTokenTypeEnum::VERIFICATION->value,
);
```

When on, once a token signs in (`SecurityUser` after `login()`, through the service of its
`OnetimeTokenAuthenticator`) or proves a contact (`OnetimeTokenAuthenticator::verifyToken()` with
`markAsUsed`), the other unused tokens of the same type sent to the same identifier or owned by the
same entity stop being valid (`OnetimeTokenService::invalidateOtherTokens()`, `validUntil` set to
now). Otherwise they stay valid until they expire - with a short code every token valid at the same
time is one more chance for each guess, while a recipient who asked for a link twice can use either. The identifier is compared like in `findToken()` (only ASCII case
is ignored), not by the column collation, so proving a code for `user@gmáil.com` does not
invalidate the pending code of `user@gmail.com`. A token invalidated between its check and
`login()` no longer signs in.

New, optional: `saveToken(..., invalidatePrevious: true)` invalidates the earlier unused tokens
of the recipient when issuing a new one, so only the newest code works. Off by default - a
project that sends a code to several contacts at once expects all of them to work.

### `session.ip` holds IPv6 addresses

`StorageEntity::$ip` used to be `VARCHAR(15)`, which only fits IPv4. A request
from an IPv6 address then failed to create or extend the session (`Data too long
for column 'ip'` in strict SQL mode). It is now `VARCHAR(45)`, the same as
`AuthLog::$ip` and `LoginAttempt::$ipAddress`. Generate a migration, or add:

```sql
ALTER TABLE session MODIFY ip VARCHAR(45) DEFAULT NULL;
```

### Erasing an identity's data

New: `DoctrineAuthenticator::eraseIdentityData($identity, $contacts)` deletes what the library
keeps about an account. A project that deletes or anonymizes accounts should call it there,
see [Erasing an identity's data](#erasing-an-identitys-data). No migration needed.

## Tests

```bash
composer install
composer test
```

Nette Tester over a throwaway SQLite file. A file rather than `:memory:` on
purpose: the authenticator opens a second connection from the same parameters
so a recorded attempt survives a rollback of the surrounding transaction, and
every in-memory connection would be its own empty database.

Against PostgreSQL (one database for all tests, so one job at a time):

```bash
DOCTRINE_AUTHENTICATOR_TEST_PGSQL=pdo-pgsql://postgres:x@127.0.0.1:5432/postgres vendor/bin/tester -j 1 -C tests
```
