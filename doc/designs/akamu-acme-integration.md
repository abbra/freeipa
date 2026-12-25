# Akamu ACME server integration

## Overview

FreeIPA already ships an ACME (RFC 8555) responder built into the Dogtag CA
subsystem (`pki-acme`, enabled automatically when the CA role is installed,
managed via `ipa-acme-manage`). [Akamu](https://forge.fedoraproject.org/freeipa/akamu)
is a separate, independently-developed ACME
server written in Rust with a much broader RFC 8555/8555-adjacent feature
set (ACME profiles, ARI, device-attestation-style token authorities, Merkle
Tree Certificate transparency, multi-CA support). It already ships
deliberate FreeIPA co-deployment support upstream (`contrib/demo/ipa/`,
`docs/src/user/deployment-ipa.md`): gssproxy/SPNEGO integration, an LDAP
profile source for Dogtag-format certificate profiles, and — most
importantly for this integration — a "Dogtag RA mode" where Akamu validates
ACME challenges itself but delegates actual certificate signing to an
existing Dogtag CA via its REST enrollment API.

This design integrates Akamu into FreeIPA the same way another external
service (Ahdapa, an OAuth2/OIDC IdP) was recently integrated: a FreeIPA-side
installer class deploys and configures the already-packaged Akamu server
and provisions the LDAP/Kerberos state Akamu needs to operate against this
IPA deployment. `ipa-server-install`, `ipa-replica-install` and
`ipa-ca-install` install it together with the CA role, `ipa-akamu-install`
adds it to an existing CA server, and `ipa-server-upgrade` refreshes an
existing installation.

Unlike Ahdapa, Akamu is **CA-adjacent**: it authenticates to Dogtag's CA REST
API with an agent-privileged TLS client certificate and can cause
certificates to be issued from IPA's CA. This changes several defaults
relative to the Ahdapa integration (see [Design](#design)).

## Use Cases

**UC1 — Fresh server install with CA.** An administrator runs
`ipa-server-install`, which installs the CA unless the server is CA-less.
Akamu is installed and configured
automatically alongside the existing `pki-acme` responder, exposed at
`https://<fqdn>/akamu/acme/directory`. Existing ACME clients pointed at
`https://<fqdn>/acme/directory` (Dogtag's responder) are unaffected.

**UC2 — Server install without CA, or with `--no-akamu`.** Akamu is not
configured: no config, RA agent identity or `cn=masters` service entry is
created, and the service is not enabled. The `cn=akamu` container and the
`Akamu Services` role exist on every deployment, because
`93-akamu.update` is applied with the other LDAP updates; the role has no
members until a host installs Akamu.

**UC3 — Replica install with `--setup-ca`.** Same as UC1, scoped to the
replica. A replica installed without `--setup-ca` does not run Akamu,
regardless of the `--no-akamu` flag. `ipa-ca-install` on an existing replica
behaves the same way as `ipa-replica-install --setup-ca`. If no server in the
deployment has Akamu, both commands print a warning and install the CA
without it.

**UC4 — Kerberos-authenticated ACME account registration.** A host, service
or user with a Kerberos ticket obtains External Account Binding (EAB)
credentials with `GET /akamu/acme/eab` via SPNEGO and registers an ACME
account with them. Akamu records the Kerberos principal on the account.
The rest is a normal ACME order: the http-01, dns-01 or tls-alpn-01
challenges still have to be satisfied, and the principal is not added to the
certificate (see [Known limitations](#known-limitations)). EAB is optional;
accounts can also be registered without it.

**UC5 — Upgrade of an existing CA-enabled server.** `ipa-server-upgrade`
refreshes Akamu on a server where it is already installed. It does not
install Akamu on a server that never had it (e.g. installed with
`--no-akamu`); `ipa-akamu-install` adds it explicitly.

## How to Use

No new user-facing FreeIPA CLI/UI surface is added by this integration for
day-to-day ACME operations — Akamu is administered via its own `akamuctl`
tool (Kerberos-authenticated: `akamuctl login --gssapi`), the same way
Ahdapa is administered via `ahdapactl`. The `admin` principal is configured
as the bootstrap operator. Akamu's own management UI is served at
`https://<fqdn>/akamu/ui/`. FreeIPA's role is limited to
install/config/upgrade/uninstall and to provisioning the LDAP/Kerberos
prerequisites Akamu needs.

- Install: `ipa-server-install`, `ipa-replica-install --setup-ca` or
  `ipa-ca-install` (Akamu deployed automatically unless `--no-akamu` is
  also given).
- Skip: add `--no-akamu` to any of these commands.
- Add to an existing CA server: `ipa-akamu-install`.
- Directory URL for ACME clients: `https://<fqdn>/akamu/acme/directory`.
- Kerberos-bound account registration: `akamu-cli` (or any ACME client
  supporting EAB) against the same directory URL, using credentials obtained
  from `GET https://<fqdn>/akamu/acme/eab` under a valid Kerberos ticket.

When adding Akamu to a deployment that does not have it yet, run
`ipa-akamu-install` on the CA renewal master first; see
[Adding Akamu to an existing CA server](#adding-akamu-to-an-existing-ca-server).

## Design

### Non-goals for this pass

- No FreeIPA Web UI changes. ACME is protocol/agent-driven; there is no
  interactive login flow analogous to Ahdapa's OIDC work to build.
- No wiring of Akamu's `[profiles.providers.ipa]` LDAP profile source.
  Akamu issues certificates through Dogtag's existing `acmeIPAServerCert`
  profile (the same profile `pki-acme` already uses), not a
  freshly-defined one.
- No cross-host CA discovery. Akamu is only installed where Dogtag is
  installed locally; it never proxies certificate requests to a CA on a
  different host.
- No SELinux policy authored here: Akamu ships its own (`contrib/selinux/
  akamu.te`/`.if`/`.fc`, likewise Ahdapa's `contrib/selinux/ahdapa.*`),
  installed by their respective RPMs, not by FreeIPA. It already covers
  the RA agent cert/key at `/var/lib/akamu/` via the dedicated
  `akamu_ra_cert_t` type and `akamu_manage_ra_cert(certmonger_t)` interface,
  so certmonger-driven renewal works under enforcing SELinux without any
  FreeIPA-side policy work. One real gap found and fixed upstream: neither
  `akamu.te` nor `ahdapa.te` granted the `map` permission on their own
  `*_var_lib_t` file type -- `manage_files_pattern()` predates that
  permission class -- which broke SQLite's mmap-based WAL/shared-memory
  access and crashed both services outright on a fresh enforcing-SELinux
  install, not just renewal.

### Topology

```
ACME client ─▶ IPA Apache (TLS, /akamu/*) ─▶ mod_proxy ─▶ Unix socket ─▶ akamu
                                                                           │
                                                        validates ACME challenges
                                                        itself (http-01/dns-01/
                                                        tls-alpn-01/EAB)
                                                                           │
                                                     mTLS (dedicated RA agent cert)
                                                                           ▼
                                                     Dogtag CA REST API (<fqdn>:8443)
                                                     POST /ca/rest/certrequests
                                                     (signs with the existing IPA CA key)

Kerberos client ─▶ GET /akamu/acme/eab (SPNEGO via gssproxy) ─▶ HKDF-derived EAB
                                                               ─▶ newAccount: account bound
                                                                 to caller's principal
```

Akamu never becomes a second root of trust: it validates and orchestrates
ACME issuance, but Dogtag signs the certificate. This coexists with, rather
than replaces, the existing `pki-acme` responder — the two are reached at
different URL paths (`/acme` vs `/akamu`) since Apache already routes
`/acme` to Dogtag's Tomcat-hosted ACME webapp
(`install/share/ipa-pki-proxy.conf.template`). Apache maps `/akamu/` to the
root of Akamu's own URL space, so its ACME routes (`/acme/...`) appear under
`/akamu/acme/`.

Apache connects to `/run/akamu/akamu.sock`, which is owned by `akamu:akamu`
with mode 0660; the installer adds the `apache` user to the `akamu` group.

### Install gating

Ahdapa is installed by default on every server (`--no-idp` to opt out)
because it has no CA-adjacent privileges. Akamu is different: it holds a
TLS client certificate that Dogtag recognizes as CA-agent-privileged. Per
discussion, Akamu still follows the **opt-out** pattern (installed by
default, `--no-akamu` to skip) for consistency with Ahdapa, but — unlike
Ahdapa — it is only ever installed on hosts that already have the CA role.

Installation is split in two, because the two halves have different
prerequisites:

1. **RA agent identity and certificate** are provisioned by steps in
   `CAInstance.configure_instance()`, guarded by `setup_akamu`
   (`not options.no_akamu`). They need only Dogtag and LDAP. The steps are
   skipped if the RA certificate file already exists.
2. **The Akamu service** is set up by `AkamuInstance.configure_instance()`,
   called from the installers after the CA. It needs the HTTP keytab, httpd
   and gssproxy, which do not exist yet while the CA is being configured on
   a new server.

### RA agent identity and credential provisioning

Akamu's Dogtag signer authenticates to `/ca/rest/certrequests` with a TLS
client certificate. Dogtag's stock `AgentCertAuth` mechanism only recognizes
two **hardcoded** LDAP groups for this — `Certificate Manager Agents` and
`Registration Manager Agents` — the same groups the existing internal `ipara`
RA agent belongs to. There is no way to scope a cert-authenticated agent to
a bespoke lower-privilege group without customizing Dogtag's `CS.cfg`, which
is out of scope here.

Akamu therefore gets its own **dedicated identity** (separate from `ipara`,
independently revocable/auditable) that must still join those same two
groups:

1. `request_ra_certificate()` generates a keypair and CSR (`CN=Akamu RA`) in
   a throwaway NSS DB and submits it with the profile `caSubsystemCert`
   (`ipalib.constants.RA_AGENT_PROFILE`). The request is authenticated with
   the existing `ipara` RA agent certificate, not with the Dogtag admin
   PKCS #12, so the Directory Manager password is not needed. The result is
   written to `/var/lib/akamu/akamu-ra-agent.pem` and
   `/var/lib/akamu/akamu-ra-agent.key`, owned by `akamu:akamu` with mode
   0400. Unlike `ra-agent.pem`, only the Akamu daemon reads them.
2. It then creates the LDAP user `uid=akamu-ra,ou=People,o=ipaca`,
   `usertype=agentType`, member of `Certificate Manager Agents` and
   `Registration Manager Agents` (not `Security Domain Administrators` —
   `ipara` needs that for domain-level operations Akamu never performs).
   Uninstallation leaves this entry behind; a later request replaces its
   certificate. The certificate is also stored in
   `cn=akamuRACert,cn=ca_renewal,cn=ipa,cn=etc`, where the other CA servers
   look for a renewed one.
3. certmonger tracks the certificate (`storage='FILE'`) with the
   `renew_akamu_ra_cert_pre` and `renew_akamu_ra_cert` helpers. The CA
   renewal master requests the new certificate and publishes it in
   `cn=ca_renewal`; the other CA servers take it from there. The
   `renew_akamu_ra_cert` helper updates the `uid=akamu-ra` entry on the
   renewal master and restarts Akamu on every server, because Akamu reads
   the certificate only when it starts.
4. Akamu's `[ca.signer]` config points at these two PEM files, with
   `url = "https://<fqdn>:8443"` and `profile_id = "acmeIPAServerCert"`.

`uid=akamu-ra` is a single identity shared by all CA servers, and every
server holds a copy of the same certificate and key. The first CA server
requests the certificate. A CA replica fetches the existing pair from another
server through kuipa as the secret `akamu/raAgent`
(`cainstance.fetch_kuipa_keys()`), and `akamuinstance.import_ra_key()`
installs it with the `ipa-custodia-akamu-ra-agent` handler, sets the
permissions and starts certmonger tracking. See
[kuipa enrollment](kuipa-enrollment.md) for the key transport.

### Adding Akamu to an existing CA server

`ipa-akamu-install` installs Akamu on a server that was installed with
`--no-akamu`, or that predates Akamu. It refuses to run, with a distinct exit
code, in these cases:

| Exit code | Reason |
|---|---|
| 2 | IPA is not configured on this host |
| 3 | The CA is not installed on this host |
| 4 | Akamu is already installed (sysupgrade state is set, or `/etc/akamu/config.toml` exists) |

If the RA certificate is not present, `AkamuInstance.install_instance()`
obtains it first. If another server already has Akamu, it fetches the
existing pair through kuipa. Otherwise it requests a new certificate, which
is possible only on the CA renewal master; on any other server the command
fails. The first `ipa-akamu-install` in a deployment therefore has to run on
the CA renewal master. The command then runs the same service configuration
as the server installer and enables the service, so that `ipactl` starts it.
It logs to `/var/log/ipaserver-akamu-install.log`.

### Known limitations

- **Kerberos principal in certificates.** Akamu can add the account's
  Kerberos principal to a certificate as a SAN, but the installer does not
  enable this (`inject_account_kpn`), and Akamu does not apply it in Dogtag
  mode, where the client's CSR is sent to Dogtag unchanged.
- **Renewal needs Akamu on the CA renewal master.** Only the renewal master
  requests a new RA certificate, and only if it tracks one. If the renewal
  role moves to a server without Akamu, run `ipa-akamu-install` there.
- **Deployments where only some servers have Akamu.** `kuipa keys fetch`
  stops at the first server that refuses the request, and a server without
  Akamu refuses `akamu/raAgent`. If that server comes first in the host's
  server list, the fetch fails after 300 seconds even though another server
  has the key.

### New files

| File | Purpose |
|---|---|
| `ipaserver/install/akamuinstance.py` | RA-agent provisioning functions and `AkamuInstance(SimpleServiceInstance)` — container, role membership (`_configure_grants()`), config, gssproxy, httpd proxy and socket group steps |
| `ipaserver/install/ipa_akamu_install.py`, `install/tools/ipa-akamu-install.in` | The `ipa-akamu-install` command |
| `install/tools/man/ipa-akamu-install.1` | Its manual page |
| `install/restart_scripts/renew_akamu_ra_cert{,_pre}.in` | certmonger helpers for the RA certificate |
| `install/share/akamu.toml.template` | Unix-socket listener, `base_url=https://$FQDN/akamu`, SQLite database, `[ca.signer] type="dogtag"` pointing at `https://$FQDN:8443` + the RA PEM paths, `profile_id="acmeIPAServerCert"`, DNSSEC validation, `[server.gssapi]`/`[admin.gssapi] gssproxy=true`, `admin@$REALM` as bootstrap operator, web UI directory, `eab_master_secret` |
| `install/share/akamu-gssproxy.conf.template` | `[service/akamu]`, `euid` of the `akamu` user. Unlike `ahdapa-gssproxy.conf.template`, it does not allow protocol transition or constrained delegation |
| `install/share/ipa-akamu-proxy.conf.template` | Apache reverse proxy, `/akamu/` → Unix socket, same security-header pattern as `ipa-idp-proxy.conf.template` |
| `install/updates/93-akamu.update` | `cn=akamu` container + `Akamu IPA CA Read` privilege (`System: Read Certificate Profiles`) / `Akamu Services` role, same LDIF pattern as `92-ahdapa.update` |

The EAB master secret is generated once, stored in
`/var/lib/akamu/eab_master_secret`, and kept across reconfiguration and
upgrades, because the Kerberos-derived EAB credentials depend on it.

The `ProxyPass` directives are inside the `<Location "/akamu/">` block and
use a backend name (`akamu-local`) different from Ahdapa's. mod_proxy would
otherwise mix up the pooled connections and the cookie path rewriting of the
two services.

New path constants in `ipaplatform/base/paths.py`: `AKAMU_CONF_DIR`,
`AKAMU_CONF`, `AKAMU_STATE_DIR`, `AKAMU_EAB_MASTER_SECRET`,
`AKAMU_RA_AGENT_PEM`/`_KEY`, `AKAMU_SOCKET_DIR`, `AKAMU_SOCKET`,
`AKAMU_GSSPROXY_CONF`, `AKAMUCTL`, `AKAMU_WEBUI_DIR`,
`HTTPD_IPA_AKAMU_PROXY_CONF`, `IPASERVER_AKAMU_INSTALL_LOG`.

New service registration in `ipaserver/masters.py`:
`service_definition('akamu', 55, 'AKAMU')` — placed after CA (50), reflecting
the dependency.

## Implementation

### Dependencies

`freeipa.spec.in` already declares `pki-acme` as a conditional dependency
that only applies when `pki-ca` is present:
`Requires: (pki-acme >= %{pki_version} if pki-ca >= 10.10.0)`. Akamu follows
the identical pattern: `Requires: (akamu if pki-ca >= 10.10.0)`. Since
`ipa-server` itself requires `pki-ca`, the package is present on every
server; whether it is configured is decided by the installer.
The same conditional also covers `akamu-client` (the `akamu-cli` ACME
protocol client used for UC4's Kerberos-bound registration) and
`akamu-webui` (the static assets `[server.webui].static_dir` points at,
served by akamu itself at `/akamu/ui/`) -- without these, the server
installs and runs, but there is no ACME client available and the
management web UI silently fails to come up.

### Backup and Restore

Two unrelated mechanisms both need to know about Akamu's files:

- **Uninstall-time restore** (`fstore`/sysrestore): the installer backs up
  any existing `/etc/akamu/config.toml`, `20-akamu.conf`, and
  `ipa-akamu-proxy.conf` before writing its own.
  `AkamuInstance.uninstall()` restores them, or removes the files if none
  existed. It also stops certmonger tracking of the RA certificate and
  empties `/var/lib/akamu`: the database, the EAB master secret and the RA
  agent PEM/key must not be inherited by a reinstall.
- **`ipa-backup`/`ipa-restore`** (disaster recovery): `AKAMU_STATE_DIR`
  (`/var/lib/akamu`) is backed up as a whole directory in `ipa_backup.py`'s
  `dirs`, covering the ACME account/order/cert CRDT database, the persisted
  `eab_master_secret`, and the RA agent PEM/key together -- these must stay
  consistent with each other and with the LDAP `uid=akamu-ra` entry restored
  in the same snapshot, so a directory-level backup takes them as one unit
  rather than special-casing the RA agent cert like `ra-agent.pem`/`.key`
  (which piggyback on `VAR_LIB_IPA` already being backed up whole).
  `/etc/akamu/config.toml`, `20-akamu.conf`, and `ipa-akamu-proxy.conf` are
  listed individually in `files`, matching every other single-purpose config
  file in that list. `ipa_restore.py` has two Akamu-specific steps. It
  removes `AKAMU_STATE_DIR` before extracting the archive, because leftover
  SQLite `-wal`/`-shm` files would be replayed onto the restored database.
  It also stops certmonger tracking of the RA certificate, because the backup
  brings back its own request and a duplicate breaks uninstall and
  reinstall.

### CLI flag

`--no-akamu` (not `--no-acme*`, to avoid clashing with existing
`ipa-acme-manage`/`pki-acme` terminology), `enroll_only`, added to
`ServerInstallInterface` next to `--no-idp`. `ipa-ca-install` has the same
option.

### Wiring into install/replica/upgrade

- `cainstance.py`: `configure_instance(setup_akamu=...)` requests the RA
  certificate on the first CA server, or imports the pair fetched through
  kuipa on a clone. `ca.py` passes `setup_akamu=not options.no_akamu`.
- `server/install.py`: calls `AkamuInstance.configure_instance()` after httpd
  is set up and the LDAP updates are applied, if
  `setup_ca and not options.no_akamu`; calls `uninstall()` in the uninstall
  path.
- `replicainstall.py`: fetches the RA key with the other kuipa secrets and
  calls `configure_instance()` after `ca.install()`, if the replica itself
  installs the CA role, `--no-akamu` is not given and another server has
  Akamu (`akamuinstance.find_akamu_servers()`).
- `ipa-ca-install`: calls `configure_instance()` after the CA installation,
  unless `--no-akamu` is given or, for a CA replica, no server has Akamu.
- `upgrade.py`: calls `AkamuInstance.upgrade_instance()` if the CA is
  configured on the host; the method returns early if the sysupgrade state
  `akamu`/`installed` is not set. A host that never had Akamu stays without
  it, and `ipa-akamu-install` installs it explicitly.

## Feature Management

### UI

None in the FreeIPA Web UI. See [Non-goals](#non-goals-for-this-pass).
Akamu serves its own management UI at `/akamu/ui/`.

### CLI

| Command | Options |
| --- | --- |
| `ipa-server-install` / `ipa-replica-install` / `ipa-ca-install` | `--no-akamu` (skip Akamu even when the CA is installed) |
| `ipa-akamu-install` | Install Akamu on a CA-enabled host that does not have it |
| `akamuctl` | Akamu's own admin CLI (Kerberos or mTLS); not a new FreeIPA command |

### Configuration

No new `ipa config-mod` options. Akamu's own `/etc/akamu/config.toml` is
entirely installer-rendered, the same way `/etc/ahdapa/ahdapa.toml` is.

## Upgrade

`ipa-server-upgrade` refreshes Akamu on servers where it is already
installed (UC5): it rewrites the Akamu, gssproxy and httpd proxy
configuration, restarts gssproxy and Akamu, and reloads httpd. If
`/etc/akamu/config.toml` is missing, it repeats the full installation. It
does not install Akamu on servers that never had it; use
`ipa-akamu-install` to add it to a CA-enabled host.

## Test plan

Existing tests:

- `ipatests/test_ipaserver/test_akamu_install.py`: unit tests for the
  `ipa-akamu-install` exit codes, the choice between requesting and fetching
  the RA certificate, an `uid=akamu-ra` entry that already exists, the
  renewal nickname, and for `upgrade_instance()` being refresh-only,
  reinstalling when the configuration is missing, and refreshing an existing
  installation.
- `ipatests/test_integration/test_kuipa_backup.py`: backup, reinstall and
  restore of a server, including the Akamu state and service.

Integration scenarios without a test yet:

- a server or CA replica installation exposes `/akamu/acme/directory`;
- an installation with `--no-akamu`, or a replica without `--setup-ca`, does
  not;
- an ACME order issues a certificate signed by the IPA CA, with and without
  Kerberos-derived EAB credentials;
- `ipa-akamu-install` adds Akamu to the CA renewal master, and then to
  another CA server;
- `ipa-server-upgrade` does not add Akamu to a server without it;
- renewal of the RA certificate on the renewal master and on other CA
  servers;
- uninstallation removes the configuration and the local RA agent state.

## Troubleshooting and debugging

- Config: `/etc/akamu/config.toml` (rendered, not hand-edited).
- Logs: `journalctl --namespace=akamu` (dedicated journal namespace,
  structured `AKAMU_EVENT_TYPE`/`AKAMU_OUTCOME` fields per Akamu's own
  conventions).
- LDAP state: `cn=akamu,cn=ipa,cn=etc,$SUFFIX` container,
  `uid=akamu-ra,ou=People,o=ipaca` RA agent entry, `Akamu Services` role.
- RA agent cert renewal: tracked by `certmonger`, inspect with
  `getcert list -f /var/lib/akamu/akamu-ra-agent.pem`.
- If `/akamu/acme/directory` returns 404: check that
  `/etc/httpd/conf.d/ipa-akamu-proxy.conf` is present. If it returns 503:
  check that the `akamu` service is active and that the `apache` user is in
  the `akamu` group.
