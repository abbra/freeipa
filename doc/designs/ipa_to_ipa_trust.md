# Create trust between separate IPA deployments

## Overview

FreeIPA provides a way to deploy centrally managed environments where users and
groups can be used to allow access to machines enrolled in the same
environment. Individual applications are hosted on these enrolled machines and
can have Kerberos principals, TLS certificates and other resources associated
with them. HBAC rules can be used to define authorization to access those
applications that use PAM stack. SUDO is one of those applications.  SUDO rules
can be defined to allow transition and execution of individual commands across
multiple sessions for users across those machines.

FreeIPA allows integration with Active Directory environments. The integration
process forms a so-called ‘trust’ relationship: IPA servers trust
authentication decisions made by Active Directory domain controllers of the
trusted forest while those domain controllers allow IPA servers to look up
identity information present in Active Directory. As a result, IPA servers can
also add AD users and groups to local HBAC and SUDO rules and those AD users
can login to machines enrolled in IPA deployment. Kerberos authentication plays
a key role in the trust to Active Directory implementation.

There is no similar solution for two independently deployed IPA environments.
The purpose of this design is to define a way to have two separate IPA
environments to trust each other and provide at least similar level of
functionality as the one existing with Active Directory.


## High level expectations

The aim with trust between two IPA deployments is for it to behave similarly to
trust to Active Directory in day to day operations. As IPA itself provides a
wider feature set than Active Directory in many areas that matter for Linux
systems, we have to take care of more details. However, overall experience
would be similar: once trust is established, users and groups from trusted IPA
deployments will be resolved on the systems belonging to the trusting IPA
deployment, while SUDO and HBAC rules can reference those users and groups
similarly to users and groups from trusted Active Directory forests.


## High level requirements

As IPA deployment A administrator, I would like to be able to establish trust
with another IPA deployment B so that:

* Users from IPA deployment B can be resolved on the machines enrolled in the IPA deployment A by SSSD
* Groups from IPA deployment B can be resolved on the machines enrolled in the IPA deployment A by SSSD
* Users from IPA deployment B can be added to external groups in the IPA deployment A via IPA API
* Groups from IPA deployment B can be added to external groups in the IPA deployment A via IPA API
* Users from IPA deployment B can be added to ID overrides in the IPA deployment A via IPA API
* Groups from IPA deployment B can be added to ID overrides in the IPA deployment A via IPA API
* Users from IPA deployment B can use Kerberos tickets to authenticate to services in the IPA deployment A
* Users from IPA deployment B can manage resources in the IPA deployment A via IPA API

When establishing trust between IPA deployments, the following details should
be taken care of:

* Creating trust information should work with a type of authentication employed
  by the IPA deployment B if this type is supported by the Kerberos
  infrastructure in the IPA deployment A. Namely, passwordless authentication
  methods should be usable for admin users on both sides.
* Information about the IPA deployment B should be discovered automatically given access to the environment with administrative privileges
    * CA chain from IPA deployment B should be made available to IPA deployment
      A to allow secure TLS connections and PKINIT operations
    * ID ranges from IPA deployment B should be made available to IPA
      deployment A to allow selection and filtering at the trust creation time
* It should be possible to establish bi-directional and single-directional trusts.


## High level design

Trust between two IPA deployments will rely on the infrastructure built for
establishing trust between IPA and Active Directory. Key points of this
infrastructure are:

* LDAP server which stores users and groups, along with the details required for MS-PAC issuance
* SSSD daemon with two separate modes for IPA client and IPA server operations
* SSSD support for a set of trusted domains being presented as ‘subdomains’ of the primary IPA domain
* Custom LDAP control to relay user/group resolution requests from SSSD on IPA client to SSSD on IPA server
* Kerberos KDC with ability to issue MS-PAC authorization data in Kerberos tickets

Additionally, in trust between IPA and Active Directory deployments Samba is
utilized to provide DCE RPC services expected by the Active Directory domain
controllers. Since IPA environments don’t require use of DCE RPC services for
their operations, trust between two IPA environments will not require presence
and configuration of Samba as a domain controller on an IPA server.


### LDAP server

IPA utilizes LDAP server to store all information about users, groups,
machines, and other objects presented in IPA environments. LDAP server is
present on each IPA server and the information is replicated across them. IPA
associates a number of attributes with each account, including security
identifier (SID) and POSIX attributes.

Each IPA LDAP server runs the same base set of plugins that, altogether,
implement semantics expected by the SSSD IPA provider. One of these plugins,
ipa-pwd-extop, is used to relay user/group resolution requests between SSSD on
an IPA client and SSSD on an IPA server. When a client needs to resolve a user
or group information from the trusted domain, SSSD will issue an LDAP request
to the IPA LDAP server. This LDAP search has special control operation
information that allows relaying the request to a SSSD instance running on the
IPA server. In turn, an SSSD instance on the IPA server will perform an LDAP
lookup against one of the domain controllers of the trusted domain in question.
Returned information is then relayed back to the LDAP client (SSSD on the IPA
client).


### SSSD on the IPA server

SSSD on the IPA server uses trusted domain object credentials to authenticate
to the domain controllers in a trusted domain. A trusted domain object (TDO)
effectively is an object in the trusted domain that has enough rights to query
information about users and groups. Access to TDO object’s credentials is
protected and is only given to SSSD on the IPA servers via their host object
principals.

Each trusted domain is represented by the SSSD as a subdomain of the primary
IPA domain. This mechanism allows a uniform presentation of all trust
agreements regardless of their type. Both trust to Active Directory and trust
to other IPA deployments will be seen as separate ‘subdomains’ because each
individual IPA or Active Directory deployment has a unique domain suffix.

SSSD presentation of the ‘subdomains’ of the primary IPA domain will need to
change. Currently, SSSD assumes only Active Directory trusts can be represented
as subdomains of the primary IPA domain. This means the internal structure of
that subdomain is always considered the same and is tied to the internal LDAP
schema and directory information tree (DIT) structure of the Active Directory.
In order to represent both AD and IPA subdomains, SSSD code needs to be
modified.

### Kerberos KDC

Kerberos KDC is responsible for issuing tickets. For communication between two
trusted domains, a set of Kerberos principals is created on both sides. These
Kerberos principals have the form of
krbtgt/[TRUSTED.REALM@TRUSTING.REALM](mailto:TRUSTED.REALM@TRUSTING.REALM)
(with TRUSTING.REALM and TRUSTED.REALM interchanged on both sides). A trusted
realm’s domain controller issues a cross-realm ticket granting ticket (TGT)
using this Kerberos principal. Since the principals exist on both sides with
the same key, the resulting ticket can be decrypted by the trusting realm’s
domain controller.

IPA Kerberos KDC performs a number of consistency checks over Kerberos tickets
issued by the trusted realm’s domain controllers. For Active Directory trust, a
requirement is that Kerberos tickets contain MS-PAC authorization data
information. The MS-PAC details allow to match properly both Kerberos and
identity information between POSIX and non-POSIX (Active Directory)
environments.

For the trust between two IPA deployments, the same approach will be taken. IPA
deployments also associate additional identity information with each Kerberos
principal and issues MS-PAC authorization data in the tickets. As a result, no
changes needed to be done to handle trust between two IPA deployments at
Kerberos level in comparison to trust between IPA and Active Directory forests.

### Trust establishment process

#### Active Directory case

For a trust between IPA and Active Directory deployments, IPA servers must run
enough compatible services so that Active Directory domain controllers can
communicate with them as with domain controllers of an Active Directory
deployment. Since IPA LDAP schema and DIT are different from Active Directory,
it was not possible to expose the LDAP server directly to Active Directory.
Instead, a path to represent IPA deployment as a separate Active Directory
forest was chosen. Together with focus on the one-way trust this allowed to
dramatically reduce a need for compatibility in required domain controller
services. IPA servers only need to run Samba to handle DCE RPC services on top
of existing IPA services.

For a trust to an Active Directory forest, only operations over DCE RPC,
authenticated with Kerberos tickets, are required. This also simplified the
process of establishing the trust between IPA and Active Directory. Since
Active Directory LDAP servers support authentication with GSSAPI Kerberos
mechanism with full encryption and data verification, no need to enforce TLS
certificates during the trust establishment process was also required.

#### IPA to IPA case

Contrary to that, use of IPA API is required to communicate with a
trusted-to-be IPA domain controller. IPA API is available over HTTPS end-point
and requires two artifacts:

* TLS certificate chain, in order to verify and trust the remote end-point and
  to be able to handle Kerberos FAST channel against the remote Kerberos KDCs

* Successful authentication as a remote IPA deployment’s user allowed to
  perform administrative operations

To perform authentication as a remote IPA deployment’s user against that remote
IPA domain controller, either the user's password or its active Kerberos ticket
is needed. A system in question also needs to be able to communicate with
remote Kerberos KDC from the remote IPA realm.

FreeIPA provides a number of passwordless authentication methods through
Kerberos: OTP, RADIUS, external IdP authentication, FIDO2 passkeys, and smart
card authentication (PKINIT). All methods but the PKINIT one require use of an
existing Kerberos ticket to create a FAST channel. Typically, either a machine
account credential or an Anonymous PKINIT service is used for this purpose. If
Kerberos realms aren’t trusting each other yet, one cannot reuse the existing
own realm’s PKINIT infrastructure to obtain a local FAST channel.

Two ways around this are implemented. The kuipa invitation needs no
credential of the remote deployment at all, and brings the remote
deployment's KDCs and CA chain along authenticated; the full-credentials
variant uses an administrator's credentials of the remote deployment and
trusts its CA chain on first use. Both are described below.

Both deployments must be at **domain level 2** before establishing an
IPA-to-IPA trust. New deployments start at level 2. Existing deployments
remain at their current level during a rolling upgrade: upgrade every IPA
server, then run `ipa domainlevel-set 2` in each deployment. The domain-level
command checks the supported range advertised by every registered server and
does not permit lowering the level. Raising it records upgrade compatibility;
it does not itself verify that kuipad is running.

Every trust-establishment path verifies that both sides are at domain level 2
before writing any trust entries:

* **Kuipa invitations** carry each side's live LDAP domain level inside the
  authenticated trust exchange; kuipad refuses to issue invitations, consume
  invitations, or write a trust when either realm is below level 2.
* **Full credentials** query the remote deployment's `domainlevel-get` over
  the authenticated remote IPA API before creating either half, and pass the
  originating deployment's CA chain and server hostname to the remote
  `trust-add --trust-secret` call so the remote side verifies the originating
  deployment as well.
* **Standalone `--trust-secret`** requires `--server` (a host belonging to the
  trusted domain) and `--ca-chain` (the peer deployment's pre-verified CA
  chain in PEM format). Before writing the local half, the server queries the
  peer's LDAP rootDSE over certificate-verified LDAPS (`ldaps://<server>:636`),
  verifying that the server serves the trusted domain's naming context and
  reports `ipaDomainLevel >= 2`. Offline shared-secret setup is not supported.

#### The local half, without Samba

Every way of establishing the trust ends with the local half of the trust
being configured natively on each side by `trust-add --type ipa` (possibly
with an explicitly given `--trust-secret`) or, for the kuipa exchange,
by kuipad writing the same entries itself (see below). The
local half is configured without Samba — no Samba,
no DCE RPC, no `ipasam` involvement, only the local LDAP directory and the
local KDC. The implementation lives in `ipaserver/ipa_trust_kdb.py`
and intentionally reuses the exact entry layout that `ipasam` writes for
Active Directory trusts (see `ipasam_set_trusted_domain()` and
`handle_cross_realm_princs()` in `daemons/ipa-sam/ipa_sam.c`), so everything
downstream — SSSD, the trust agents, the KDC — sees a uniform structure
regardless of the trust type:

* **Trusted domain object (TDO).** A single LDAP entry
  `cn=<remote-domain>,cn=ad,cn=trusts,<suffix>` (object classes
  `ipaNTTrustedDomain`, `ipaIDObject`, `posixAccount`, plus the
  `ipaTrustObject` auxiliary class and `ipaPartnerTrustType` added by the
  command itself, the same way as for AD trusts). Its
  `ipaNTTrustAuthIncoming`/`ipaNTTrustAuthOutgoing` attributes carry the
  shared secret NDR-encoded as `trustAuthInOutBlob`, byte-identical to
  Samba’s `ndr_pack()` output for the same secret; `ipaNTFlatName`,
  `ipaNTTrustPartner`, `ipaNTTrustType`, `ipaNTTrustDirection` and
  `ipaNTSupportedEncryptionTypes` are set to the IPA-to-IPA-appropriate
  values. `ipaNTTrustedDomainSID` carries the remote deployment's domain
  SID when available. In a one-way trust the two sides have complementary
  directions; `--two-way=true` enables both.
  The TDO account's `gidNumber` is resolved from the local Samba domain entry's
  `ipaNTFallbackPrimaryGroup` when an AD trust has been installed on the
  same deployment and falls back to the root group otherwise — the account
  (`uid=<remote-flat>$`, `uidNumber=-1`, `homeDirectory=/dev/null`) has no
  real login. The TDO lives in the same
  `cn=ad,cn=trusts` container as the TDOs of AD trusts, although the
  trust is not to AD: SSSD reads trusted domain objects from this
  container only, so a TDO anywhere else would leave the trusted users
  unresolvable. `cn=ad,cn=trusts` is created at install and upgrade time
  (`install/updates/60-trusts.update`) and no longer only by
  `ipa-adtrust-install`.
* **Cross-realm principals.** One principal per direction, created as
  child entries of the TDO, mirroring `handle_cross_realm_princs()`:
  - inbound: `krbtgt/<LOCAL.REALM>@<REMOTE.REALM>`, enabled, keyed with the
    shared secret, and the trust-agent principal
    `krbtgt/<LOCAL-flat>@<REMOTE.REALM>` (aliased
    `<LOCAL-flat$>@<REMOTE.REALM>`), also keyed with the secret but with
    ticket issuance disabled (`krbTicketFlags` =
    `KRB_DISALLOW_ALL_TIX`); read access to its key is granted to the trust
    agent account and the `trust admins` group via
    `ipaAllowedToPerform;read_keys`, exactly as ipasam does for AD trusts;
  - outbound: `krbtgt/<REMOTE.REALM>@<LOCAL.REALM>`
    and `krbtgt/<REMOTE-flat>@<LOCAL.REALM>` (aliased
    `<REMOTE-flat$>@<LOCAL.REALM>`), both enabled.

  The keys are derived from the shared secret and set through the
  `2.16.840.1.113730.3.8.10.5` keytab extended operation handled by
  `ipa_pwd_extop.c`’s `ipapwd_getkeytab()`; the `GetKeytabControl` request
  is BER-encoded byte-identically to the C reference encoder
  `ipaasn1_enc_getkt()` (`asn1/ipa_asn1.c`).
* **ID range.** `trust-add` maps the remote deployment’s users and groups
  with an `ipa-ad-trust-posix` ID range (global POSIX mapping, no
  per-subdomain ranges, no SID space to discover) — see
  `validate_range`/`add_range` in `ipaserver/plugins/trust.py`.

The command is idempotent: re-running it updates the existing TDO and
principals (rotating the keys when a new secret is given) rather than
failing on the already-existing entries. Run without credentials, without a
secret and without an invitation against a trust that already exists, it
changes neither: it only completes the bookkeeping that remains after
kuipad recorded the trust (the ID range and the trust type). The remote half
is configured either by kuipad of the remote deployment or, in the
full-credentials variant, through the remote deployment's own IPA API; the
remote deployment's Samba is never involved either.

#### Establishing the trust with kuipa

[kuipa](https://forge.fedoraproject.org/freeipa/kuipa) already runs on every
IPA server as `kuipad` and knows how to prove, between two realms that have
never met, who is who: every server has an anchor key, each realm's anchors
vouch for its servers, and a one-time invitation carries one of the inviting
realm's anchors out of band. kuipa's own design describes the exchange
(kuipa `docs/DESIGN.md`, "Trusted IPA realms"); this section describes how
FreeIPA drives it and what FreeIPA adds on top.

Neither administrator authenticates to the other realm. The two realms'
kuipad daemons do, with keys that prove which realm each belongs to:

```mermaid
sequenceDiagram
    actor AdminB as Admin B
    participant ApiB as IPA API B
    participant KB as kuipad B
    actor AdminA as Admin A
    participant ApiA as IPA API A
    participant KA as kuipad A

    AdminB->>ApiB: ipa trust-invite --days=2
    ApiB->>KB: oddjob kuipa_trust_invitation
    Note over KB: one-time secret, only its hash is stored<br/>in cn=trusts,cn=kuipa,cn=etc
    KB-->>AdminB: ipa-ku-trust1:B.TEST:anchor:direction:secret
    AdminB-->>AdminA: invitation, out of band
    AdminA->>ApiA: ipa trust-add b.test --kuipa-invitation --server=ipa1.b.test
    ApiA->>KA: oddjob kuipa_establish_trust (invitation on stdin)
    KA->>KB: advertisement of B, verified with the invitation's anchor
    KA->>KB: POST /ipa/ku/trust/{kid}: ML-KEM to B's trust key, carrying the invitation secret,<br/>A's anchors and delegation, signed by a server of A
    Note over KB: uses up the invitation, derives the trust secret<br/>and the confirmation code, keeps the trust pending
    KB-->>KA: ML-KEM response
    Note over KA: derives the same trust secret and code,<br/>records the trust in A's directory
    KA-->>AdminA: confirmation code NNNN-NNNN
    AdminA-->>AdminB: confirmation code, out of band (authentic, need not be secret)
    AdminB->>ApiB: ipa trust-add a.test --type ipa --kuipa-confirm NNNN-NNNN
    ApiB->>KB: oddjob kuipa_confirm_trust
    Note over KB: code matches: records the trust in B's directory
    Note over ApiB: ID range of A's users, trust type
```

The request is sealed to one of B's trust keys, not with the invitation
secret: the secret travels inside it, and B recognises it by the hash it
stored. B verifies A's delegation with the anchors the request itself
carries, because B has no other record of A. Whoever holds the invitation
before A therefore gets B to accept *their* anchors under A's name, and a
recorded trust would let them mint cross-realm tickets of B's users. So B
records nothing until its administrator confirms the exchange with the code
A's side printed. Both sides derive the code from the exchange's shared
secrets, its transcript and both realms' anchors as each side saw them: a
code A's administrator reads out matches only the exchange A itself
finished. kuipa proves this in its Tamarin model
(`contrib/tamarin/trust.spthy`, `ConfirmedPartnerIsGenuine`), which has
no rule for an attacker holding B's trust key and re-sealing A's request.

What FreeIPA adds on top of kuipa's exchange:

* **Front end.** `ipa trust-invite [--days] [--two-way=true]` asks kuipad for an
  invitation; `ipa trust-add DOMAIN --kuipa-invitation --server=SERVER
  [--two-way=true]` has kuipad establish the trust offered by the invitation
  through SERVER, a server of the inviting deployment, and prints the
  confirmation code in its summary; `ipa trust-add DOMAIN --type ipa
  --kuipa-confirm CODE` on the inviting deployment confirms it. Both commands default
  to one-way; both administrators must specify `--two-way=true` for a two-way
  trust. A direction mismatch is refused. In the default one-way trust, users
  of the inviting deployment B can authenticate to services in A, but not
  vice versa. The API worker cannot read kuipad's key ring, so
  all go through oddjob helpers (`org.freeipa.kuipa-trust-invitation`,
  `org.freeipa.kuipa-establish-trust`, `org.freeipa.kuipa-confirm-trust`)
  that run kuipad as root; the helpers
  take their arguments on standard input, so the invitation never shows in a
  process list. The commands need the Replication Administrators
  privilege, like every command that calls a root helper. The invitation's
  realm must be the upper-cased DOMAIN.
  Earlier prototype invitations and requests lacked the direction field and
  are not compatible; regenerate invitations when updating the daemons.
* **The trust is recorded as an IPA trust.** The daemon of each side creates
  the trusted domain object and the cross-realm principals in exactly the
  layout of the previous section, in `cn=ad,cn=trusts`, with the shared
  secret both sides derived. kuipad writes them itself (the `LdapDirectory` of
  kuipad, with the access its own ACIs in `install/updates/74-kuipa.update`
  give it), because the responder side runs inside kuipad's HTTP handler,
  where no IPA API call is available. The Python
  `ipa_trust_kdb.py` and kuipad's Rust implementation therefore produce the
  same entries; kuipa tests the Rust side against the output of the Python
  functions. The default one-way trust creates complementary inbound and
  outbound TDOs and cross-realm principals. With `--two-way=true` on both commands,
  both directions are created, and each TDO has direction 3 and
  `ipaPartnerTrustType` 35. The invitation's direction is bound to the
  one-time secret and authenticated exchange.
  Changing the direction of an existing kuipa trust is refused; delete it
  on both sides before establishing it in a different direction.
  Besides the TDO, kuipad keeps its own record of the partner
  (`ipaKUTrustedRealm`), which it refreshes from the partner's verified
  advertisement and publishes in its realm advertisement, so that
  `kuipa trusted-realms` on every enrolled host installs the partner's KDCs
  and PKINIT CA chain verified through its own realm.
* **The domain SID travels with the exchange.** FreeIPA's KDC checks the PAC
  of a cross-realm ticket against the `ipaNTTrustedDomainSID` of the TDO,
  and every IPA deployment with SID support has a domain SID of its own
  (`ipaNTSecurityIdentifier` of `cn=<domain>,cn=ad,cn=etc`) that nobody can
  read anonymously. The partner description kuipa exchanges, in both
  directions and in the signed advertisement, carries that SID when the
  realm has one, so the SID in the TDO is authenticated by the same anchors
  as the realm's servers.
* **The POSIX ID ranges travel with it too.** Every IPA deployment has local
  POSIX ID ranges (`ipaRangeType: ipa-local`), and its users have IDs in
  them: that is why the ID range of a trusted IPA domain is of the
  `ipa-ad-trust-posix` type, which takes the IDs as they are. The partner
  description kuipa exchanges carries the realm's local ranges, first ID and
  size, under the same anchors as the SID; kuipad keeps them in its record
  of the partner (`ipaKUTrustedRealm`) and refreshes them from the partner's
  advertisement.
* **The inviting side confirms.** kuipad of the inviting deployment keeps
  the accepted trust as a pending value (`ipaKUTrustPending` on
  `cn=trusts,cn=kuipa,cn=etc`: the partner, the direction, the trust
  secret, a hash of the code and an expiry of 7 days), readable by the
  kuipa daemons only. Nothing is in `cn=ad,cn=trusts` and nothing is
  advertised until `trust-add --kuipa-confirm`: kuipad then deletes the
  exact pending value, which only one server can do, and records the trust
  as above; if recording fails the value is put back. A code that matches
  no pending trust records nothing; if the code and domain are right,
  someone else may have used the invitation: issue a new one. kuipad refuses to confirm a trust that would
  replace an existing one of the same realm or domain, unless kuipa
  recorded it and the partner keeps one of its anchors (a renewal); a TDO
  kuipa did not record, such as an AD trust, is never replaced. The code is
  only a check: it needs an authentic channel between the administrators,
  such as a phone call, not a confidential one.
* **ID ranges and trust type are IPA's.** kuipad does not make ID ranges.
  `trust-add --kuipa-invitation` creates, for the SID of the partner, one
  range of the trusted domain for each range the partner advertised
  (`B.TEST_id_range`, `B.TEST_id_range_2`, ...). On the side that issued the
  invitation, the trust is pending when the other side connects; its
  administrator runs `ipa trust-add DOMAIN --type ipa --kuipa-confirm CODE`
  once, which confirms the trust, makes the ranges and sets the trust type.
  Without `--kuipa-confirm`, on a trust kuipa already recorded, it only
  makes the ranges and sets the trust type. `--base-id` and
  `--range-size` give one range instead, and `--trusted-range BASE:SIZE`
  (with `--trust-secret`) any number; without any of them and without
  ranges a partner has no range, and `trust-add` says so. A range that
  overlaps one of ours is refused by the directory, as any other. The
  full-credentials flow reads the other deployment's ranges with
  `idrange-find` and gives it ours the same way.
* **Common trust infrastructure and Default Trust View.** Initial
  deployment (`ipa-server-install` / `ipa-replica-install`) and upgrade
  create the local domain's NT attributes, the fallback primary group and
  the Default Trust View by default, while `ipa-adtrust-install` sets up
  Samba only when Active Directory trust is needed. ID overrides in the
  Default Trust View work for IPA-to-IPA trusts without Samba or
  `ipa-adtrust-install`.
* **Tickets through a capaths entry.** SSSD writes a `[capaths]` entry for
  every trusted domain it finds, which makes a client get a TGT of the
  trusted realm from the trusted realm's KDC, with the PAC of the client's
  own realm in it, before asking for the service ticket. The KDC of the
  trusted realm now accepts such a TGT: for a client that is not in its
  database a PAC of a trusted domain is as good in a TGT of its own realm as
  it is in a service ticket for S4U2Proxy. Before, every ticket across the
  trust failed with `TGT has been revoked` once SSSD had found the trust.
* **Removing it.** `ipa trust-del DOMAIN` deletes the TDO with its
  principals, and the partner record from kuipa, so no new host installs the
  realm and the next `kuipa trusted-realms` on the others removes it.
* **CA chains.** There is no separate CA chain exchange: the partner's CA
  chain and KDC anchors reach every host through kuipa's verified
  advertisements, not through a file an administrator has to distribute with
  `ipa-certupdate`.

#### Trust type auto-detection

`trust-add` detects the type of the remote deployment during the initial
domain lookup: if the remote LDAP rootDSE carries the `ipaDomainLevel`
attribute, the domain is another IPA deployment, otherwise it is an Active
Directory forest. `--type` is therefore optional and is usually omitted; it
defaults to the detected type, and an explicitly given type that contradicts
the detection is rejected with a validation error. The type determines the
local bookkeeping — IPA trusts always use `ipa-ad-trust-posix` ID ranges and
skip the Active Directory-specific ID space discovery — so an undetected or
misdetected target can never silently produce an unusable range mapping.

### Full-credentials variant of `trust-add`

The kuipa invitation exists precisely because neither
administrator has a credential in the other realm. When one does — for
example when the deployments are managed by the same team —
`trust-add` can be given the remote deployment's administrator
credentials directly and does all of the work itself, from a single
server, in a single command:

```
ipa trust-add b.example.test --admin admin --password [--two-way=true]
```

For an administrator using HOTP or TOTP, provide B's authenticated CA chain
with `--otp --ca-chain=/path/to/b-ca.pem`. The CLI reads that file on the
machine running `ipa` and sends its PEM contents to the IPA API; API callers
send PEM text as `ca_chain`, not a path. The command prompts for the password
and one-time code separately. The chain must be obtained and verified out of
band: it anchors anonymous PKINIT for FAST. A chain fetched without
authentication is not accepted for this mode.
The remote administrator also needs trust-management privileges and
membership in `trust admins`, which grants access to the cross-realm keys.

The deployment type is detected automatically (see "Trust type
auto-detection" above), so no `--type` is needed. What the command
does on each side:

* Locally, it generates a fresh random shared secret and configures
  the local half of the trust — the trust object, the cross-realm
  principal and the ID range mapping deployment B's users and groups
  (always `ipa-ad-trust-posix` for IPA-to-IPA trusts).
* On the remote deployment, it authenticates to its IPA API as the
  given administrator and runs the local-only `trust-add` there with the
  *same* secret, creating the matching remote half.

For password plus OTP, the helper authenticates once and creates the remote
half before the local half, so that a one-time code is never replayed. If
local creation fails after the remote operation succeeds, the command
reports that the remote half may remain and gives cleanup instructions.
The password-only path retains its existing local-first ordering. Neither
path makes changes across two deployments atomic.

Both halves need the SID of the other domain, which the KDCs check the PAC
of a cross-realm ticket against: the command asks the other deployment for
its SID (`trustconfig-show`) before it sets up the local half, and gives the
other deployment ours (`trust-add --trusted-sid`, used with `--trust-secret`;
a deployment without a SID, one that has not run `ipa-adtrust-install`, is
refused). The calls to the other deployment's API are made by the
`org.freeipa.server.trust_remote` oddjob helper, running
`ipaserver.trust_remote` in its own process: the Kerberos libraries of the
API worker read their configuration once per thread and would take the hosts
of the other realm for hosts of ours. The password and trust secret are sent
to the helper on standard input, not in command-line arguments. Without
`--server`, a server is found by the `_ldap._tcp` SRV records of the domain.

Like the kuipa invitation, the credentials flow defaults to one-way: B's
users can authenticate to A. `--two-way=true` creates principals in both
directions. The password-only flow can fetch B's CA chain on first use; the
OTP flow requires the chain out of band. Running the command again
re-establishes the trust with a newly generated secret on both sides.

##### Anchoring the remote API call: trust on first use

A needs B's CA chain before connecting to B's HTTPS API. It either uses the
chain supplied with `--ca-chain` as its sole TLS anchor, or, for the
password-only flow, fetches B's chain from `/ipa/config/ca.crt` over an
unverified connection and imports it into the local CA store. The latter is
trust on first use; the summary reports the imported chain's SHA-256
fingerprints so an administrator can check them out of band. Run
`ipa-certupdate` on the other servers and clients to distribute that chain.

The remote API connection uses GSSAPI mutual authentication for B's
`HTTP/<host>` principal as well as TLS verification against B's chain.
For OTP, the explicitly supplied CA chain also anchors anonymous PKINIT to
B's KDC before the helper uses that ticket as FAST armor for the
password-and-OTP exchange.

With `--ca-chain` the flow has no TOFU at all; without it, TOFU is
an accepted and documented tradeoff: the GSSAPI-bound API session is
the security boundary, where the kuipa invitation's one-time secret and
anchor are.

