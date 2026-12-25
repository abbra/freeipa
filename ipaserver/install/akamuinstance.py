# Copyright (C) 2026 FreeIPA Contributors, see 'COPYING' for license.

from __future__ import absolute_import

import base64
import contextlib
import logging
import os
import pwd
import secrets
import tempfile

import ipalib.constants
from ipalib import api, errors, x509
from ipalib.install import certmonger
from ipaplatform import services
from ipaplatform.constants import constants as platformconstants
from ipaplatform.paths import paths
from ipaplatform.tasks import tasks
from ipaserver.install import certs, kuipadinstance, sysupgrade
from ipaserver.install.service import SimpleServiceInstance
from ipapython import dogtag, ipautil
from ipapython.certdb import IPA_CA_TRUST_FLAGS, EMPTY_TRUST_FLAGS
from ipapython.dn import DN

logger = logging.getLogger(__name__)

AKAMU_USER = 'akamu'
AKAMU_RA_UID = 'akamu-ra'
AKAMU_RA_SUBJECT_CN = 'Akamu RA'
ROLE_NAME = 'Akamu Services'


def _get_akamu_user():
    try:
        return pwd.getpwnam(AKAMU_USER)
    except KeyError:
        raise RuntimeError(
            "System user '{}' does not exist. "
            "Ensure the akamu package is installed.".format(AKAMU_USER))


# ---------------------------------------------------------------------------
# RA-agent identity + certificate provisioning.
#
# These are scheduled as CAInstance steps (see cainstance.py's
# configure_instance()), not as part of AkamuInstance.configure_instance():
# they only need Dogtag/LDAP, which is already up at that point, unlike the
# rest of the Akamu service, which additionally needs HTTP_KEYTAB/httpd/
# gssproxy to exist first.
# ---------------------------------------------------------------------------

def find_akamu_servers(conn):
    """Return the names of all servers with Akamu, in any service state.

    Unlike masters.find_providing_servers(), this includes hidden servers
    and servers still being installed: they hold the shared RA key as well.
    """
    try:
        entries = conn.get_entries(
            DN(api.env.container_masters, api.env.basedn),
            filter=conn.make_filter(
                {'objectClass': 'ipaConfigObject', 'cn': 'AKAMU'},
                rules=conn.MATCH_ALL),
            attrs_list=['cn'])
    except errors.NotFound:
        return set()
    # entry DN shape: cn=AKAMU,cn=<fqdn>,cn=masters,$SUFFIX
    return {entry.dn[1].value.lower() for entry in entries}


def _ensure_akamu_state_dir():
    # The akamu package's own tmpfiles.d normally creates this with the
    # right ownership well before install runs, but request_ra_certificate()
    # can run this early (as part of CAInstance.configure_instance(), before
    # AkamuInstance's own steps ever touch this directory), so don't rely
    # on that alone.
    akamu_pw = _get_akamu_user()
    os.makedirs(paths.AKAMU_STATE_DIR, mode=0o750, exist_ok=True)
    os.chown(paths.AKAMU_STATE_DIR, akamu_pw.pw_uid, akamu_pw.pw_gid)


def request_ra_certificate(ca):
    """Request the Akamu RA certificate from Dogtag.

    Mirrors CAInstance.__request_ra_certificate() almost verbatim,
    substituting the Akamu RA's own subject and output paths. Must run
    after Dogtag is started, and only on the first (non-clone) CA server.

    :param ca: the CAInstance performing a non-clone install/upgrade
    """
    _ensure_akamu_state_dir()
    try:
        chain = dogtag.get_ca_certchain(ca_host=ca.fqdn)
    except Exception as e:
        raise RuntimeError("Unable to retrieve CA chain: %s" % str(e))

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdb = certs.CertDB(ca.realm, nssdir=tmpdir)
        chain_file = os.path.join(tmpdir, "chain.pem")

        data = base64.b64decode(chain)
        ipautil.run(
            [paths.OPENSSL, "pkcs7", "-inform", "DER", "-print_certs",
             "-out", chain_file], stdin=data, capture_output=False)

        tmpdb.create_noise_file()
        tmpdb.create_passwd_file()
        tmpdb.create_certdbs()
        tmpdb.load_cacert(chain_file, IPA_CA_TRUST_FLAGS)

        (keytype, keysize) = certs.get_key_type_and_strength(
            api.env.key_type_size)
        if keytype == "mldsa":
            keysize = f"ML-DSA-{keysize}"

        csrfile = os.path.join(tmpdb.secdir, "csr")
        cmd = [
            paths.CERTUTIL, "-d", tmpdb.secdir, "-R",
            "-s", str(DN(('CN', AKAMU_RA_SUBJECT_CN), ca.subject_base)),
            "-k", keytype,
            "-z", os.path.join(tmpdb.secdir, tmpdb.noise_fname),
            "-f", tmpdb.passwd_fname, "-o", csrfile, "-a"]
        if keytype.lower() == 'rsa':
            cmd.extend(["-g", keysize])
        else:
            cmd.extend(["-q", keysize])
        ipautil.run(cmd)

        # Authenticate the enrollment with the ipara RA agent pair instead of
        # unsealing the Dogtag admin PKCS #12 (which requires the DM password,
        # unavailable on the upgrade path). Dogtag's AgentCertAuth authorizes
        # the "Certificate Manager Agents" group, which both ipara and akamu-ra
        # belong to, so the ipara agent may enroll the caSubsystemCert profile.
        tmpdb.pki_issue_ra_certificate(
            csrfile=csrfile, certfile=paths.AKAMU_RA_AGENT_PEM,
            client_certfile=paths.RA_AGENT_PEM,
            client_keyfile=paths.RA_AGENT_KEY)

        cert = x509.load_certificate_from_file(paths.AKAMU_RA_AGENT_PEM)
        tmpdb.add_cert(cert, AKAMU_RA_SUBJECT_CN, EMPTY_TRUST_FLAGS)
        # The p12 is transient (lives in the tmp DB and is cleaned up on exit);
        # a fresh random password is safer than reusing the DM password.
        p12_password = secrets.token_hex(16)
        pk12_pwdfile = ipautil.write_tmp_file(p12_password)
        tmpdb.export_pkcs12(
            os.path.join(tmpdb.secdir, "akamu-ra.p12"),
            pk12_pwdfile.name, AKAMU_RA_SUBJECT_CN)
        certs.install_key_from_p12(
            os.path.join(tmpdb.secdir, "akamu-ra.p12"),
            p12_password, paths.AKAMU_RA_AGENT_KEY)

    _create_akamu_ra_agent(ca, cert)
    _set_akamu_ra_cert_perms()
    # Deferred import: cainstance.py imports akamuinstance (for the
    # __request_akamu_ra_certificate/__import_akamu_ra_key steps) too, so
    # a module-level import here would be a real circular import.
    # pylint: disable-next=cyclic-import
    from ipaserver.install import cainstance
    cainstance.update_people_entry(cert)
    # Replace what a removed installation may have left there: other servers
    # would pick up that certificate, which does not match the new key.
    cainstance.update_ca_renewal_entry(
        api.Backend.ldap2, ipalib.constants.AKAMU_RA_NICKNAME, cert)
    configure_agent_renewal()


def _create_akamu_ra_agent(ca, cert):
    """Create uid=akamu-ra under o=ipaca and join the two Dogtag agent
    groups that AgentCertAuth recognizes for mutual-TLS agent auth.

    Deliberately omits "Security Domain Administrators" -- ipara needs it
    for domain-level operations Akamu never performs.

    Uninstallation leaves the entry behind; it is then given the new
    certificate in place of the old one.
    """
    conn = api.Backend.ldap2
    user_dn = DN(('uid', AKAMU_RA_UID), ('ou', 'People'), ca.basedn)
    entry = conn.make_entry(
        user_dn,
        objectClass=['top', 'person', 'organizationalPerson',
                     'inetOrgPerson', 'cmsuser'],
        uid=[AKAMU_RA_UID],
        sn=[AKAMU_RA_UID],
        cn=[AKAMU_RA_UID],
        usertype=["agentType"],
        userstate=["1"],
        userCertificate=[cert],
        description=['2;%s;%s;%s' % (
            cert.serial_number,
            DN(ca.ca_subject),
            DN(('CN', AKAMU_RA_SUBJECT_CN), ca.subject_base))])
    try:
        conn.add_entry(entry)
    except errors.DuplicateEntry:
        existing = conn.get_entry(user_dn)
        existing['userCertificate'] = entry['userCertificate']
        existing['description'] = entry['description']
        conn.update_entry(existing)

    for group_cn in ('Certificate Manager Agents',
                     'Registration Manager Agents'):
        group_dn = DN(('cn', group_cn), ('ou', 'groups'), ca.basedn)
        with contextlib.suppress(errors.AlreadyGroupMember):
            conn.add_entry_to_group(user_dn, group_dn, 'uniqueMember')


def _set_akamu_ra_cert_perms():
    # Unlike ipara's RA cert (read by IPA's own Python code, hence group
    # ipaapi), this cert/key is read exclusively by the akamu daemon
    # itself, so akamu must own it outright.
    akamu_pw = _get_akamu_user()
    for fname in (paths.AKAMU_RA_AGENT_PEM, paths.AKAMU_RA_AGENT_KEY):
        os.chown(fname, akamu_pw.pw_uid, akamu_pw.pw_gid)
        os.chmod(fname, 0o400)
        tasks.restore_context(fname)


def configure_agent_renewal():
    try:
        certmonger.start_tracking(
            certpath=(paths.AKAMU_RA_AGENT_PEM, paths.AKAMU_RA_AGENT_KEY),
            ca=ipalib.constants.RENEWAL_CA_NAME,
            profile=ipalib.constants.RA_AGENT_PROFILE,
            pre_command='renew_akamu_ra_cert_pre',
            post_command='renew_akamu_ra_cert',
            storage='FILE')
    except RuntimeError as e:
        logger.error(
            "certmonger failed to start tracking Akamu RA certificate: %s",
            e)


def import_ra_key(value):
    """Install the Akamu RA PEM cert+key fetched through kuipa."""
    _ensure_akamu_state_dir()
    kuipadinstance.import_key('ipa-custodia-akamu-ra-agent', value)
    _set_akamu_ra_cert_perms()
    configure_agent_renewal()


# ---------------------------------------------------------------------------
# The Akamu service instance: container LDIF, config.toml, gssproxy conf,
# httpd proxy conf, daemon start. Wired from server/install.py and
# server/replicainstall.py, not from CAInstance.configure_instance() --
# httpd/HTTP_KEYTAB don't exist yet at that point on a fresh master install.
# ---------------------------------------------------------------------------

class AkamuInstance(SimpleServiceInstance):
    def __init__(self, fstore=None):
        super(AkamuInstance, self).__init__("akamu")
        self.fstore = fstore
        self.fqdn = None
        self.realm = None
        self.domain = None

    def configure_instance(self, realm, host_name, domain, ldap_suffix=None):
        self.fqdn = host_name
        self.realm = realm
        self.domain = domain

        self.step("creating akamu container", self._create_container)
        self.step("granting akamu service role membership",
                  self._configure_grants)
        self.step("configuring akamu", self._configure_akamu)
        self.step("configuring gssproxy for akamu", self._configure_gssproxy)
        self.step("configuring httpd proxy for akamu",
                  self._configure_httpd_proxy)
        self.step("granting httpd access to the akamu socket",
                  self._configure_socket_group)

        super(AkamuInstance, self).create_instance(
            gensvc_name='AKAMU',
            fqdn=self.fqdn,
            ldap_suffix=ldap_suffix or ipautil.realm_to_suffix(self.realm),
            realm=self.realm
        )
        # httpd already has ipa-akamu-proxy.conf on disk (written by
        # _configure_httpd_proxy above), but won't proxy /akamu until
        # reloaded; wait for akamu's socket first so httpd doesn't proxy
        # to it before it's actually listening.
        ipautil.wait_for_open_socket(paths.AKAMU_SOCKET, timeout=60)
        services.knownservices.httpd.reload_or_restart()
        sysupgrade.set_upgrade_state('akamu', 'installed', True)

    def _create_container(self):
        self._ldap_update(['93-akamu.update'])

    def _configure_grants(self):
        service = 'HTTP/{}@{}'.format(self.fqdn, self.realm)
        api.Command.role_add_member(ROLE_NAME, service=[service])

    def _write_secure(self, path, content, akamu_pw):
        fd = os.open(path,
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchown(fd, akamu_pw.pw_uid, akamu_pw.pw_gid)
        with os.fdopen(fd, 'w') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())

    def _get_eab_master_secret(self, akamu_pw):
        """Read back a previously-generated EAB master secret, or generate
        and persist a new one. Never rotate an existing secret -- every
        already-registered ACME account's Kerberos-derived EAB credential
        depends on it staying stable across reconfigure/upgrade runs."""
        if os.path.isfile(paths.AKAMU_EAB_MASTER_SECRET):
            with open(paths.AKAMU_EAB_MASTER_SECRET) as f:
                secret = f.read().strip()
            if secret:
                return secret
            logger.warning(
                "%s is empty; generating a new EAB master secret",
                paths.AKAMU_EAB_MASTER_SECRET)

        secret = secrets.token_hex(32)
        os.makedirs(paths.AKAMU_STATE_DIR, mode=0o750, exist_ok=True)
        self._write_secure(paths.AKAMU_EAB_MASTER_SECRET, secret, akamu_pw)
        os.chown(paths.AKAMU_STATE_DIR, akamu_pw.pw_uid, akamu_pw.pw_gid)
        return secret

    def _configure_akamu(self):
        akamu_pw = _get_akamu_user()
        eab_secret = self._get_eab_master_secret(akamu_pw)

        sub_dict = dict(
            REALM=self.realm,
            FQDN=self.fqdn,
            DOMAIN=self.domain,
            AKAMU_SOCKET=paths.AKAMU_SOCKET,
            AKAMU_STATE_DIR=paths.AKAMU_STATE_DIR,
            AKAMU_RA_AGENT_PEM=paths.AKAMU_RA_AGENT_PEM,
            AKAMU_RA_AGENT_KEY=paths.AKAMU_RA_AGENT_KEY,
            IPA_CA_CRT=paths.IPA_CA_CRT,
            EAB_MASTER_SECRET=eab_secret,
            AKAMU_WEBUI_DIR=paths.AKAMU_WEBUI_DIR,
        )

        os.makedirs(paths.AKAMU_CONF_DIR, mode=0o750, exist_ok=True)

        if self.fstore:
            self.fstore.backup_file(paths.AKAMU_CONF)

        template = os.path.join(
            paths.USR_SHARE_IPA_DIR, "akamu.toml.template")
        conf = ipautil.template_file(template, sub_dict)
        self._write_secure(paths.AKAMU_CONF, conf, akamu_pw)

        os.chown(paths.AKAMU_CONF_DIR, akamu_pw.pw_uid, akamu_pw.pw_gid)

    def _configure_gssproxy(self):
        akamu_pw = _get_akamu_user()

        sub_dict = dict(
            HTTP_KEYTAB=paths.HTTP_KEYTAB,
            AKAMU_USER=str(akamu_pw.pw_uid),
        )

        template = os.path.join(
            paths.USR_SHARE_IPA_DIR, "akamu-gssproxy.conf.template")
        conf = ipautil.template_file(template, sub_dict)

        if self.fstore:
            self.fstore.backup_file(paths.AKAMU_GSSPROXY_CONF)

        with open(paths.AKAMU_GSSPROXY_CONF, 'w') as f:
            f.write(conf)
            ipautil.flush_sync(f)
        os.chmod(paths.AKAMU_GSSPROXY_CONF, 0o644)

        services.knownservices.gssproxy.restart()

    def _configure_httpd_proxy(self):
        sub_dict = dict(
            AKAMU_SOCKET=paths.AKAMU_SOCKET,
        )

        template = os.path.join(
            paths.USR_SHARE_IPA_DIR, "ipa-akamu-proxy.conf.template")
        conf = ipautil.template_file(template, sub_dict)

        if self.fstore:
            self.fstore.backup_file(paths.HTTPD_IPA_AKAMU_PROXY_CONF)

        with open(paths.HTTPD_IPA_AKAMU_PROXY_CONF, 'w') as f:
            f.write(conf)
            ipautil.flush_sync(f)
        os.chmod(paths.HTTPD_IPA_AKAMU_PROXY_CONF, 0o644)

    def _configure_socket_group(self):
        # Akamu's Unix socket is owned by akamu:akamu (SocketGroup=akamu in
        # its systemd unit); httpd needs group membership to connect to it
        # via mod_proxy. "usermod -a -G" is idempotent.
        ipautil.run([
            paths.USERMOD, '-a', '-G', AKAMU_USER,
            str(platformconstants.HTTPD_USER)])

    def uninstall(self):
        super(AkamuInstance, self).uninstall()

        try:
            certmonger.stop_tracking(certfile=paths.AKAMU_RA_AGENT_PEM)
        except RuntimeError as e:
            logger.error(
                "certmonger failed to stop tracking the Akamu RA "
                "certificate: %s", e)
        # The state dir also holds akamu.db and the EAB master secret, which
        # a reinstall must not inherit.
        with contextlib.suppress(FileNotFoundError):
            for entry in os.scandir(paths.AKAMU_STATE_DIR):
                ipautil.remove_file(entry.path)

        for filepath in (paths.HTTPD_IPA_AKAMU_PROXY_CONF,
                         paths.AKAMU_GSSPROXY_CONF,
                         paths.AKAMU_CONF):
            if self.fstore and self.fstore.has_file(filepath):
                self.fstore.restore_file(filepath)
            else:
                ipautil.remove_file(filepath)

        sysupgrade.set_upgrade_state('akamu', 'installed', False)

    def install_instance(self, ca):
        """Install Akamu on a CA host that does not have it yet.

        :param ca: a configured CAInstance for this host
        """
        self.fqdn = api.env.host
        self.realm = api.env.realm
        self.domain = api.env.domain

        if not os.path.isfile(paths.AKAMU_RA_AGENT_PEM):
            # A new certificate would lock out servers using the current one
            if find_akamu_servers(api.Backend.ldap2) - {self.fqdn.lower()}:
                # pylint: disable-next=cyclic-import
                from ipaserver.install import cainstance
                import_ra_key(kuipadinstance.fetch_key(
                    cainstance.AKAMU_KEY, wait=300))
            elif ca.is_renewal_master():
                request_ra_certificate(ca)
            else:
                raise RuntimeError(
                    "No other server has Akamu. Install it on the CA "
                    "renewal master first.")

        self.configure_instance(self.realm, self.fqdn, self.domain)

    def upgrade_instance(self, ca=None):
        """Refresh Akamu on a host where it is already installed.

        Installs nothing: a host that never had Akamu (e.g. installed
        with --no-akamu) stays without it; use ipa-akamu-install to
        add it.

        :param ca: a configured CAInstance for this host, or None if this
            host doesn't have the CA role
        """
        if ca is None or not ca.is_configured():
            return  # not (or no longer) a CA host: nothing to do

        if not sysupgrade.get_upgrade_state("akamu", "installed"):
            return  # never installed: refresh-only

        self.fqdn = api.env.host
        self.realm = api.env.realm
        self.domain = api.env.domain

        if not os.path.isfile(paths.AKAMU_CONF):
            logger.warning(
                "akamu config is missing, forcing reinstallation")
            self.install_instance(ca)
            return

        self._configure_akamu()
        self._configure_gssproxy()
        self._configure_httpd_proxy()
        logger.info("Restarting akamu")
        self.restart()
        # akamu's restart alone does not pick up the rewritten proxy config
        services.knownservices.httpd.reload_or_restart()
