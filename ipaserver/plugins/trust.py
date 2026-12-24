# Authors:
#     Alexander Bokovoy <abokovoy@redhat.com>
#     Martin Kosek <mkosek@redhat.com>
#
# Copyright (C) 2011  Red Hat
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import dbus
import dbus.mainloop.glib
import hashlib
import json
import logging
import re
import secrets


from ipalib.messages import (
    add_message,
    BrokenTrust)
from ipalib.plugable import Registry
from ipalib.request import context
from .baseldap import (
    pkey_to_value,
    entry_to_dict,
    LDAPCreate,
    LDAPDelete,
    LDAPUpdate,
    LDAPSearch,
    LDAPRetrieve,
    LDAPObject,
    LDAPQuery)
from .dns import dns_container_exists
from ipaplatform.paths import paths
from ipapython.dn import DN
from ipapython.dnsutil import query_srv
from ipapython.ipautil import realm_to_suffix
from ipalib import api, Str, StrEnum, Password, Bool, _, ngettext, Int, Flag
from ipalib.constants import DOMAIN_LEVEL_2
from ipalib import x509
from ipalib.install import certstore
from ipalib.util import create_https_connection
from ipalib import Command
from ipalib import errors
from ipalib import messages
from ipalib import output
from ldap import SCOPE_SUBTREE
from time import sleep
from ipaserver.dcerpc_common import (TRUST_ONEWAY,
                                     TRUST_BIDIRECTIONAL,
                                     TRUST_JOIN_EXTERNAL,
                                     LSA_TRUST_ATTRIBUTE_NON_TRANSITIVE,
                                     trust_type_string,
                                     trust_direction_string,
                                     trust_status_string,
                                     ipatrust_encode_type)
import ipaserver
from ipaserver import ipa_trust_kdb
from ipaserver.plugins.privilege import principal_has_privilege


try:
    import pysss_murmur
    _murmur_installed = True
except Exception as e:
    _murmur_installed = False

try:
    import pysss_nss_idmap
    _nss_idmap_installed = True
except Exception as e:
    _nss_idmap_installed = False

_bindings_installed = False
if api.env.in_server:
    try:
        import ipaserver.dcerpc
        _bindings_installed = True
    except ImportError:
        pass

__doc__ = _("""
Cross-realm trusts

Manage trust relationship between IPA and Active Directory domains.

In order to allow users from a remote domain to access resources in IPA domain,
trust relationship needs to be established. Currently IPA supports only trusts
between IPA and Active Directory domains under control of Windows Server 2008
or later, with functional level 2008 or later.

Please note that DNS on both IPA and Active Directory domain sides should be
configured properly to discover each other. Trust relationship relies on
ability to discover special resources in the other domain via DNS records.

Examples:

1. Establish cross-realm trust with Active Directory using AD administrator
   credentials:

   ipa trust-add --type=ad <ad.domain> --admin <AD domain administrator> \
           --password

2. List all existing trust relationships:

   ipa trust-find

3. Show details of the specific trust relationship:

   ipa trust-show <ad.domain>

4. Delete existing trust relationship:

   ipa trust-del <ad.domain>

Once trust relationship is established, remote users will need to be mapped
to local POSIX groups in order to actually use IPA resources. The mapping
should be done via use of external membership of non-POSIX group and then
this group should be included into one of local POSIX groups.

Example:

1. Create group for the trusted domain admins' mapping and their local POSIX
group:

   ipa group-add --desc='<ad.domain> admins external map' \
           ad_admins_external --external
   ipa group-add --desc='<ad.domain> admins' ad_admins

2. Add security identifier of Domain Admins of the <ad.domain> to the
   ad_admins_external group:

   ipa group-add-member ad_admins_external --external 'AD\\Domain Admins'

3. Allow members of ad_admins_external group to be associated with
   ad_admins POSIX group:

   ipa group-add-member ad_admins --groups ad_admins_external

4. List members of external members of ad_admins_external group to see
   their SIDs:

   ipa group-show ad_admins_external


GLOBAL TRUST CONFIGURATION

When IPA AD trust subpackage is installed and ipa-adtrust-install is run, a
local domain configuration (SID, GUID, NetBIOS name) is generated. These
identifiers are then used when communicating with a trusted domain of the
particular type.

1. Show global trust configuration for Active Directory type of trusts:

   ipa trustconfig-show --type ad

2. Modify global configuration for all trusts of Active Directory type and set
   a different fallback primary group (fallback primary group GID is used as a
   primary user GID if user authenticating to IPA domain does not have any
   other primary GID already set):

   ipa trustconfig-mod --type ad --fallback-primary-group "another AD group"

3. Change primary fallback group back to default hidden group (any group with
   posixGroup object class is allowed):

   ipa trustconfig-mod --type ad --fallback-primary-group "Default SMB Group"
""")

logger = logging.getLogger(__name__)

register = Registry()

_trust_type_option = StrEnum(
         'trust_type',
         cli_name='type',
         label=_('Trust type (ad for Active Directory, default)'),
         values=('ad',),
         default='ad',
         autofill=True,
        )

# trust-add has no default: the type is detected from the remote
# deployment (see _resolve_trust_type) so that ipa trust-add works
# the same way for both Active Directory and IPA targets
_trust_add_type_option = StrEnum(
    'trust_type?',
    cli_name='type',
    label=_('Trust type (ad for Active Directory, ipa for '
            'another IPA deployment; detected automatically if '
            'not specified)'),
    values=('ad', 'ipa'),
    default=None,
    autofill=True,
)


def _resolve_trust_type(options, trusted_realm_domain, remote_is_ipa):
    """Default or validate the --type option based on the detected
    type of the remote deployment.

    Mutates options['trust_type'] and returns the resolved value.
    """
    trust_type = options.get('trust_type')
    if trust_type is None:
        options['trust_type'] = 'ipa' if remote_is_ipa else 'ad'
    elif remote_is_ipa and trust_type != 'ipa':
        raise errors.ValidationError(
            name='trust_type',
            error=_('%s appears to be an IPA deployment, not Active '
                    'Directory; use --type ipa')
            % trusted_realm_domain)
    elif not remote_is_ipa and trust_type == 'ipa':
        raise errors.ValidationError(
            name='trust_type',
            error=_('%s does not appear to be an IPA deployment; use '
                    '--type ad')
            % trusted_realm_domain)
    return options['trust_type']


def _fetch_remote_ipa_ca_chain(server):
    """Fetch the remote deployment's CA chain without TLS verification.

    GETs the public ``/ipa/config/ca.crt`` endpoint (the same artifact
    ipa-client-install downloads) over a connection that deliberately
    does not verify the server certificate. This is the
    trust-on-first-use step of the full-credentials IPA-to-IPA trust
    flow: it only runs after verification against the local CA bundle
    failed, and the fetched chain is only acted upon after the
    caller's trust decision.
    """
    conn = None
    try:
        conn = create_https_connection(server, 443, no_verify=True)
        conn.request('GET', '/ipa/config/ca.crt')
        response = conn.getresponse()
        if response.status != 200:
            logger.warning(
                'trust-add: %s /ipa/config/ca.crt returned HTTP %d',
                server, response.status)
            return None
        return response.read()
    except OSError as e:
        logger.warning('trust-add: unable to fetch the CA chain of %s: %s',
                       server, e)
        return None
    finally:
        if conn is not None:
            conn.close()


def _discover_server(domain):
    """A server of the IPA deployment of `domain`: the first of its LDAP
    SRV records, else the name of the domain itself"""
    try:
        records = query_srv('_ldap._tcp.%s' % domain)
    except Exception:  # pylint: disable=broad-except
        records = []
    if records:
        return str(records[0].target).rstrip('.')
    return domain


def _prepare_remote_ca(server, remote_realm, ca_chain):
    """The CA chain the API of the remote IPA deployment is reached with.

    When a --ca-chain file is given, it is the trust anchor as-is (strict
    mode): the TLS handshake itself rejects a server whose certificate does
    not chain to it. Otherwise the chain is fetched from the remote's
    public /ipa/config/ca.crt endpoint over an unverified connection and
    imported into the local CA store (trust on first use). The chain
    matters for what TLS trusts afterwards (e.g. PKINIT against the remote
    KDC); the API session itself is independently bound to the remote
    realm by GSSAPI authentication to its HTTP service principal with
    mutual authentication, which a forged CA chain alone cannot reproduce.

    Returns (the chain, PEM, imported certificates). The imported
    certificates feed the command summary, so the administrator can
    cross-check them out of band.
    """
    supplied = ca_chain is not None
    try:
        chain = ca_chain.encode('ascii') if supplied else \
            _fetch_remote_ipa_ca_chain(server)
    except UnicodeEncodeError as e:
        raise errors.ValidationError(
            name='ca_chain',
            error=_('CA chain must be PEM-encoded ASCII')) from e
    if chain is None:
        raise errors.NetworkError(
            uri='https://%s/ipa/config/ca.crt' % server,
            error=_('Unable to fetch the CA chain'))
    try:
        certs = x509.load_certificate_list(chain)
    except (ValueError, TypeError) as e:
        raise errors.ValidationError(
            name='ca_chain' if supplied else 'realm_server',
            error=_('Cannot parse the CA chain: %s') % e)
    if not certs:
        raise errors.ValidationError(
            name='ca_chain' if supplied else 'realm_server',
            error=_('The CA chain contains no certificates'))
    if supplied:
        return ca_chain, []
    # Make this deployment trust the chain persistently (trusted for
    # general use and marked good for PKINIT/KDC validation)
    ldap = api.Backend.ldap2
    imported = []
    for index, cert in enumerate(certs):
        nickname = '%s IPA CA %d' % (remote_realm, index)
        try:
            certstore.put_ca_cert(
                ldap, api.env.basedn, cert, nickname, trusted=True,
                ext_key_usage={x509.EKU_PKINIT_KDC,
                               x509.EKU_PKINIT_CLIENT_AUTH})
        except errors.DuplicateEntry:
            pass
        imported.append(cert)
    return chain.decode('ascii'), imported


def require_ipa_trust_domain_level(myapi):
    if myapi.Command.domainlevel_get()['result'] < DOMAIN_LEVEL_2:
        raise errors.ValidationError(
            name='domain level',
            error=_('IPA-to-IPA trusts require domain level %(level)d or '
                    'higher') % dict(level=DOMAIN_LEVEL_2))


def domain_sid(trustconfig_show):
    """The SID of a deployment's domain, None if it has no SID
    configuration (ipa-adtrust-install not run).

    :param trustconfig_show: the deployment's trustconfig-show command, as a
        function of its options
    """
    try:
        result = trustconfig_show(trust_type='ad')['result']
    except errors.PublicError:
        return None
    sid = result.get('ipantsecurityidentifier')
    if isinstance(sid, (list, tuple)):
        sid = sid[0] if sid else None
    return sid or None


ID_RANGE_RE = re.compile(r'(?P<base>\d+):(?P<size>\d+)')
# the largest POSIX ID is 2^32 - 2: 2^32 - 1 means "no ID"
MAX_POSIX_ID = 2 ** 32 - 2


def parse_id_range(text):
    """(first ID, size) of an ID range written BASE:SIZE"""
    match = ID_RANGE_RE.fullmatch(text)
    if match is None:
        raise errors.ValidationError(
            name='trusted_ranges',
            error=_('%s is not an ID range, BASE:SIZE') % text)
    base, size = int(match.group('base')), int(match.group('size'))
    if base < 1 or size < 1 or base + size - 1 > MAX_POSIX_ID:
        raise errors.ValidationError(
            name='trusted_ranges',
            error=_('%s is not a range of POSIX IDs') % text)
    return base, size


def local_id_ranges(idrange_find):
    """The local POSIX ID ranges of a deployment, as (first ID, size) pairs.

    :param idrange_find: its idrange-find command, as a function of its
        options
    """
    result = idrange_find(iparangetype='ipa-local', sizelimit=0)['result']
    ranges = []
    for entry in result:
        base = entry.get('ipabaseid')
        size = entry.get('ipaidrangesize')
        if isinstance(base, (list, tuple)):
            base = base[0]
        if isinstance(size, (list, tuple)):
            size = size[0]
        ranges.append((int(base), int(size)))
    return sorted(ranges)


def add_trusted_ipa_ranges(myapi, range_name, dom_sid, ranges):
    """Add the ID ranges of a trusted IPA domain: its own POSIX ranges, so
    its users keep the IDs they have. The first range has `range_name`, the
    others the number after it."""
    for index, (base, size) in enumerate(ranges):
        name = range_name if index == 0 else '%s_%d' % (
            range_name, index + 1)
        myapi.Command['idrange_add'](
            name,
            ipabaseid=base,
            ipaidrangesize=size,
            ipabaserid=0,
            iparangetype='ipa-ad-trust-posix',
            ipanttrusteddomainsid=dom_sid)


def run_trust_remote(request):
    """Run `request` in the oddjob helper of ipaserver.trust_remote, which
    acts on the other IPA deployment as its administrator"""
    stdout = oddjob_call('org.freeipa.server', 'trust_remote',
                         json.dumps(request))
    try:
        answer = json.loads(stdout)
    except ValueError:
        raise errors.ExecutionError(
            message=_('Unable to run a command of %s') % request['domain'])
    error = answer.get('error')
    if error:
        if error['type'] == 'AuthenticationError':
            raise errors.ValidationError(
                name='realm_admin',
                error=_('Unable to authenticate to %(domain)s as '
                        '%(admin)s: %(error)s') % dict(
                            domain=request['domain'],
                            admin=request['admin'],
                            error=error['message']))
        raise errors.ExecutionError(
            message=_('%(domain)s: %(type)s: %(error)s') % dict(
                domain=request['domain'], type=error['type'],
                error=error['message']))
    return answer


def _otp_cleanup_error(error, remote_domain, local_domain):
    return errors.ExecutionError(
        message=_(
            'Trust setup failed: %(error)s. The remote trust may '
            'remain on %(remote)s. On that deployment, inspect the trust '
            'with "ipa trust-show %(local)s"; if it is safe to remove, run '
            '"ipa trust-del %(local)s". This also removes any pre-existing '
            'trust for that domain.'
        ) % dict(error=str(error), remote=remote_domain, local=local_domain))


def configure_remote_ipa_half(remote_domain, realm_server, realm_admin,
                              realm_passwd, local_domain, local_server,
                              trust_secret, bidirectional,
                              ca_chain=None, local_half=None,
                              local_sid=None, local_ranges=(), otp=None):
    """Configure the other IPA deployment's own half of the trust.

    Authenticates to the remote deployment's IPA API as the given
    administrator and runs a local-only trust_add there with the same
    shared secret as our half. This creates on the remote side the
    trust object, the cross-realm principal and the ID range that
    maps our deployment's users and groups.

    The remote deployment's CA is not trusted locally yet, so the API
    connection is anchored on its chain (see _prepare_remote_ca): the
    --ca-chain file when given, otherwise the chain fetched from the
    remote's public /ipa/config/ca.crt endpoint and imported into the
    local CA store (trust on first use).

    The KDCs of both deployments check the PAC of a cross-realm ticket
    against the SID of the domain that issued it, so each half needs the
    SID of the other domain, and each needs the POSIX ID ranges of the
    other deployment to make the range of its users. `local_half`, when
    given, is called with the remote domain's SID and ranges; with OTP it
    runs after the remote half so that the code is used only once.
    `local_sid` and `local_ranges` are ours, for the remote half.

    Returns the list of CA certificates imported from the remote
    deployment (empty when --ca-chain was given or the remote chain
    was already trusted locally).
    """
    server = realm_server or _discover_server(remote_domain)
    cacert, imported = _prepare_remote_ca(
        server, remote_domain.upper(), ca_chain)
    with open(paths.CA_CRT, encoding='ascii') as f:
        local_ca_chain = f.read()
    request = dict(
        domain=remote_domain, server=realm_server, api_server=server,
        admin=realm_admin,
        password=realm_passwd, cacert=cacert, local_domain=local_domain,
        local_server=local_server, local_ca_chain=local_ca_chain,
        trust_secret=trust_secret, bidirectional=bool(bidirectional))
    if otp is not None:
        try:
            info = run_trust_remote(dict(
                request, action='establish', otp=otp, trusted_sid=local_sid,
                trusted_ranges=['%d:%d' % r for r in local_ranges]))
        except Exception as e:
            raise _otp_cleanup_error(e, remote_domain, local_domain) from e
        if local_half is not None:
            try:
                local_half(info['sid'], [tuple(r) for r in info['ranges']])
            except Exception as e:
                raise _otp_cleanup_error(e, remote_domain, local_domain) from e
        return imported
    if local_half is not None:
        info = run_trust_remote(dict(request, action='info'))
        remote_sid = info['sid']
        remote_direction = info.get('direction')
        expected_direction = (
            TRUST_BIDIRECTIONAL if bidirectional
            else ipa_trust_kdb.LSA_TRUST_DIRECTION_OUTBOUND)
        if (remote_direction is not None
                and remote_direction != expected_direction):
            raise errors.ValidationError(
                name='trust direction',
                error=_('Delete the existing remote trust before changing '
                        'its direction'))
        if remote_sid is None:
            raise errors.ValidationError(
                name='realm_server',
                error=_('%s has no domain SID: run '
                        'ipa-adtrust-install there first')
                % remote_domain)
        local_half(remote_sid, [tuple(r) for r in info['ranges']])
    run_trust_remote(dict(
        request, action='trust_add', trusted_sid=local_sid,
        trusted_ranges=['%d:%d' % r for r in local_ranges]))
    return imported


# Trust invitations are issued and used by kuipad, which runs the exchange
# with the other deployment's kuipad (kuipa DESIGN.md, "Establishing the
# trust"). The API worker cannot open the daemon's key ring, so it calls
# the oddjob helpers, which run kuipad as root.
KUIPA_INVITATION_RE = re.compile(
    r'ipa-ku-trust1:(?P<realm>[A-Za-z0-9._-]+):[A-Za-z0-9_-]+:[23]:'
    r'[A-Za-z0-9_-]+')
KUIPA_SERVER_RE = re.compile(r'[A-Za-z0-9._-]+')
# The code kuipad prints when it uses an invitation, which the inviting
# deployment confirms the trust with: 8 digits, NNNN-NNNN
KUIPA_CODE_RE = re.compile(r'(?P<head>[0-9]{4})-?(?P<tail>[0-9]{4})')
KUIPA_CODE_LINE_RE = re.compile(
    r'^confirmation code: (?P<code>[0-9]{4}-[0-9]{4})$', re.MULTILINE)
# establishing a trust makes network requests to the other deployment
ODDJOB_TIMEOUT = 120


def oddjob_call(service, method, *args):
    """Run a method of an oddjob service, return its standard output.

    oddjob takes its arguments as strings, and the helpers read them from
    standard input, so that secrets are in no process list.
    """
    try:
        # private: SystemBus() is process-wide, see kuipa_enrollment_string
        bus = dbus.SystemBus(private=True)
        try:
            obj = bus.get_object(service, '/')
            iface = dbus.Interface(obj, service)
            ret, stdout, stderr = getattr(iface, method)(
                *map(str, args), timeout=ODDJOB_TIMEOUT)
        finally:
            bus.close()
    except dbus.DBusException as e:
        raise errors.ExecutionError(
            message=_('Unable to reach %(service)s on this server: %(error)s')
            % dict(service=service, error=e))
    if ret != 0:
        raise errors.ExecutionError(
            message=_('%(service)s %(method)s failed: %(error)s') % dict(
                service=service, method=method,
                error=str(stderr).strip() or ret))
    return str(stdout).strip()


def kuipa_oddjob(method, *args):
    """Run an org.freeipa.kuipa oddjob helper, return its standard output"""
    return oddjob_call('org.freeipa.kuipa', method, *args)


def kuipa_establish_trust(invitation, server, bidirectional=False):
    """Have kuipad establish the trust offered by the invitation.

    Returns the confirmation code, NNNN-NNNN, which the administrator of the
    deployment that issued the invitation needs to confirm the trust there.
    """
    out = kuipa_oddjob('kuipa_establish_trust', invitation, server,
                       'true' if bidirectional else 'false')
    match = KUIPA_CODE_LINE_RE.search(out)
    if match is None:
        raise errors.ExecutionError(
            message=_('kuipa established the trust but returned no '
                      'confirmation code'))
    return match.group('code')


def kuipa_confirm_trust(domain, code):
    """Have kuipad record the trust the deployment of `domain` established
    with this deployment's invitation, confirmed by the code it printed."""
    kuipa_oddjob('kuipa_confirm_trust', domain.lower(), code)


def _normalize_kuipa_code(code):
    """NNNN-NNNN from the code as typed, or a ValidationError"""
    match = KUIPA_CODE_RE.fullmatch(code.strip().replace(' ', '-'))
    if match is None:
        raise errors.ValidationError(
            name='kuipa_confirm',
            error=_('Not a confirmation code: 8 digits, as NNNN-NNNN'))
    return '%s-%s' % (match.group('head'), match.group('tail'))


def _validate_kuipa_confirm(**options):
    """Check the --kuipa-confirm form of trust-add, return the code"""
    if options.get('trust_type') not in (None, 'ipa'):
        raise errors.ValidationError(
            name='kuipa_confirm',
            error=_('Confirmation codes are only for trusts to IPA '
                    'deployments (--type ipa)'))
    for name in ('realm_admin', 'realm_passwd', 'otp', 'trust_secret',
                 'kuipa_invitation', 'ca_chain', 'trusted_sid',
                 'trusted_ranges', 'outbound'):
        if options.get(name):
            raise errors.ValidationError(
                name=name,
                error=_('Cannot be combined with --kuipa-confirm'))
    return _normalize_kuipa_code(options['kuipa_confirm'])


def _validate_kuipa_invitation(domain, **options):
    """Check the --kuipa-invitation form of trust-add"""
    if options.get('trust_type') not in (None, 'ipa'):
        raise errors.ValidationError(
            name='kuipa_invitation',
            error=_('Invitations are only for trusts to IPA deployments '
                    '(--type ipa)'))
    for name in ('realm_admin', 'realm_passwd', 'otp', 'trust_secret',
                 'ca_chain'):
        if options.get(name):
            raise errors.ValidationError(
                name=name,
                error=_('Cannot be combined with --kuipa-invitation'))
    server = options.get('realm_server')
    if not server or not KUIPA_SERVER_RE.fullmatch(server):
        raise errors.ValidationError(
            name='realm_server',
            error=_('A server of the trusted deployment is required with '
                    '--kuipa-invitation'))
    match = KUIPA_INVITATION_RE.fullmatch(options['kuipa_invitation'])
    if match is None:
        raise errors.ValidationError(
            name='kuipa_invitation', error=_('Not a trust invitation'))
    if match.group('realm') != domain.upper():
        raise errors.ValidationError(
            name='kuipa_invitation',
            error=_('The invitation is from realm %(realm)s, not from the '
                    'realm of domain %(domain)s') % dict(
                        realm=match.group('realm'), domain=domain))


DEFAULT_RANGE_SIZE = 200000

DBUS_IFACE_TRUST = 'com.redhat.idm.trust'

CRED_STYLE_SAMBA = 1
CRED_STYLE_KERBEROS = 2


def make_trust_dn(env, trust_type, dn):
    assert isinstance(dn, DN)
    if trust_type:
        # Trusts of every type, AD and IPA, live in cn=ad: SSSD only looks
        # there for trusted domain objects.
        container_dn = DN(env.container_adtrusts, env.basedn)
        return DN(dn, container_dn)
    return dn


def find_adtrust_masters(ldap, api):
    """
    Returns a list of names of IPA servers with ADTRUST component configured.
    """

    try:
        entries, _truncated = ldap.find_entries(
                "cn=ADTRUST",
                base_dn=api.env.container_masters + api.env.basedn
        )
    except errors.NotFound:
        entries = []

    return [entry.dn[1].value for entry in entries]


def verify_samba_component_presence(ldap, api):
    """
    Verifies that Samba is installed and configured on this particular master.
    If Samba is not available, provide a heplful hint with the list of masters
    capable of running the commands.
    """

    adtrust_present = api.Command['adtrust_is_enabled']()['result']

    hint = _(
        ' Alternatively, following servers are capable of running this '
        'command: %(masters)s'
        )

    def raise_missing_component_error(message):
        masters_with_adtrust = find_adtrust_masters(ldap, api)

        # If there are any masters capable of running Samba requiring commands
        # let's advertise them directly
        if masters_with_adtrust:
            message += hint % dict(masters=', '.join(masters_with_adtrust))

        raise errors.NotFound(
            name=_('AD Trust setup'),
            reason=message,
        )

    # We're ok in this case, bail out
    if adtrust_present and _bindings_installed:
        return

    # First check for packages missing
    elif not _bindings_installed:
        error_message = _(
            'Cannot perform the selected command without Samba 4 support '
            'installed. Make sure you have installed server-trust-ad '
            'sub-package of IPA.'
        )

        raise_missing_component_error(error_message)

    # Packages present, but ADTRUST instance is not configured
    elif not adtrust_present:
        error_message = _(
            'Cannot perform the selected command without Samba 4 instance '
            'configured on this machine. Make sure you have run '
            'ipa-adtrust-install on this server.'
        )

        raise_missing_component_error(error_message)


def generate_creds(trustinstance, style, **options):
    """
    Generate string representing credentials using trust instance
    Input:
       trustinstance -- ipaserver.dcerpc.TrustInstance object
       style         -- style of credentials
                        CRED_STYLE_SAMBA -- for using with Samba bindings
                        CRED_STYLE_KERBEROS -- for obtaining Kerberos ticket
       **options     -- options with realm_admin and realm_passwd keys

    Result:
       a string representing credentials with first % separating
       username and password
       None is returned if realm_passwd key returns nothing from options
    """
    creds = None
    password = options.get('realm_passwd', None)
    if password:
        admin_name = options.get('realm_admin')
        sp = []
        sep = '@'
        if style == CRED_STYLE_SAMBA:
            sep = "\\"
            sp = admin_name.split(sep)
            if len(sp) == 1:
                sp.insert(0, trustinstance.remote_domain.info['name'])
        elif style == CRED_STYLE_KERBEROS:
            sp = admin_name.split('\\')
            if len(sp) > 1:
                sp = [sp[1]]
            else:
                sp = admin_name.split(sep)
            if len(sp) == 1:
                sp.append(
                    trustinstance.remote_domain.info['dns_domain'].upper()
                )
        creds = "{name}%{password}".format(name=sep.join(sp),
                                            password=password)
    return creds


def add_range(myapi, trustinstance, range_name, dom_sid, *keys, **options):
    """
    First, we try to derive the parameters of the ID range based on the
    information contained in the Active Directory.

    If that was not successful, we go for our usual defaults (random base,
    range size 200 000, ipa-ad-trust range type). IPA-to-IPA trusts
    always use the ipa-ad-trust-posix range type and skip the AD
    discovery step.

    Any of these can be overridden by passing appropriate CLI options
    to the trust-add command.
    """

    range_size = None
    range_type = None
    base_id = None

    # First, get information about ID space from AD
    # However, we skip this step if other than ipa-ad-trust-posix
    # range type is enforced, or if this is an IPA-to-IPA trust where
    # the msSFU30DomainInfo object does not exist in the target
    # deployment to begin with

    is_ipa_trust = options.get('trust_type') == 'ipa'
    explicit_range_type = options.get('range_type')
    if not is_ipa_trust and \
            explicit_range_type in (None, 'ipa-ad-trust-posix'):

        # Get the base dn
        domain = keys[-1]
        basedn = realm_to_suffix(domain)

        # Search for information contained in
        # CN=ypservers,CN=ypServ30,CN=RpcServices,CN=System
        info_filter = '(objectClass=msSFU30DomainInfo)'
        info_dn = DN('CN=ypservers,CN=ypServ30,CN=RpcServices,CN=System')\
            + basedn

        # Get the domain validator
        domain_validator = ipaserver.dcerpc.DomainValidator(myapi)
        if not domain_validator.is_configured():
            raise errors.NotFound(
                reason=_('Cannot search in trusted domains without own '
                         'domain configured. Make sure you have run '
                         'ipa-adtrust-install on the IPA server first'))

        creds = None
        if trustinstance:
            # Re-use AD administrator credentials if they were provided
            creds = generate_creds(trustinstance,
                                   style=CRED_STYLE_KERBEROS, **options)
            if creds:
                domain_validator._admin_creds = creds
        # KDC might not get refreshed data at the first time,
        # retry several times
        for _retry in range(10):
            info_list = domain_validator.search_in_dc(domain,
                                                      info_filter,
                                                      None,
                                                      SCOPE_SUBTREE,
                                                      basedn=info_dn,
                                                      quiet=True)

            if info_list:
                info = info_list[0]
                break
            sleep(2)

        required_msSFU_attrs = ['msSFU30MaxUidNumber', 'msSFU30OrderNumber']

        if not info_list:
            # We were unable to gain UNIX specific info from the AD
            logger.debug("Unable to gain POSIX info from the AD")
        else:
            if all(attr in info for attr in required_msSFU_attrs):
                logger.debug("Able to gain POSIX info from the AD")
                range_type = 'ipa-ad-trust-posix'

                max_uid = info.get('msSFU30MaxUidNumber')
                # if max_gid is missing, assume 0 and the max will
                # be obtained from max_uid. We just checked that
                # msSFU30MaxUidNumber is defined
                max_gid = info.get('msSFU30MaxGidNumber', [b'0'])
                max_id = int(max(max_uid, max_gid)[0])

                base_id = int(info.get('msSFU30OrderNumber')[0])
                range_size = (1 + (max_id - base_id) // DEFAULT_RANGE_SIZE)\
                    * DEFAULT_RANGE_SIZE

    # Second, options given via the CLI options take precedence to discovery
    if options.get('range_type', None):
        range_type = options.get('range_type', None)
        if is_ipa_trust and range_type != 'ipa-ad-trust-posix':
            raise errors.ValidationError(
                name=_('id range type'),
                error=_('Only ipa-ad-trust-posix is allowed for '
                        '--range-type when adding an IPA trust.'))
    elif is_ipa_trust:
        # IPA-to-IPA trusts use POSIX ID ranges so that the trusted
        # deployment's users and groups resolve consistently on both
        # sides of the trust
        range_type = 'ipa-ad-trust-posix'
    elif not range_type:
        range_type = 'ipa-ad-trust'

    if options.get('range_size', None):
        range_size = options.get('range_size', None)
    elif not range_size:
        range_size = DEFAULT_RANGE_SIZE

    if options.get('base_id', None):
        base_id = options.get('base_id', None)
    elif not base_id:
        # Generate random base_id if not discovered nor given via CLI
        # IPA-to-IPA trusts have no domain SID, use the domain name as
        # the seed in that case
        seed = dom_sid if dom_sid is not None else keys[-1]
        if not isinstance(seed, bytes):
            seed = seed.encode('utf-8')
        base_id = DEFAULT_RANGE_SIZE + (
            pysss_murmur.murmurhash3(
                seed,
                len(seed), 0xdeadbeef
            ) % 10000
        ) * DEFAULT_RANGE_SIZE

    # Finally, add new ID range
    idrange_args = dict(ipabaseid=base_id,
                        ipaidrangesize=range_size,
                        ipabaserid=0,
                        iparangetype=range_type)
    if dom_sid is not None:
        idrange_args['ipanttrusteddomainsid'] = dom_sid
    myapi.Command['idrange_add'](range_name, **idrange_args)

    # Return the values that were generated inside this function
    return range_type, range_size, base_id


def fetch_trusted_domains_over_dbus(myapi, *keys, **options):
    if not _bindings_installed:
        return

    forest_name = keys[0]
    method_options = []
    if options.get('realm_server', None):
        method_options.extend(['--server', options['realm_server']])
    if options.get('realm_admin', None):
        method_options.extend(['--admin', options['realm_admin']])
    if options.get('realm_passwd', None):
        method_options.extend(['--password', options['realm_passwd']])

    # Calling oddjobd-activated service via DBus has some quirks:
    # - Oddjobd registers multiple canonical names on the same address
    # - python-dbus only follows name owner changes when mainloop is in use
    # See https://fedorahosted.org/oddjob/ticket/2 for details
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    try:
        _ret = 0
        _stdout = ''
        _stderr = ''
        bus = dbus.SystemBus()
        intf = bus.get_object(DBUS_IFACE_TRUST, "/",
                              follow_name_owner_changes=True)
        fetch_domains_method = intf.get_dbus_method(
                'fetch_domains',
                dbus_interface=DBUS_IFACE_TRUST)
        # Oddjobd D-BUS method definition only accepts fixed number
        # of arguments on the command line. Thus, we need to pass
        # remaining ones as ''. There are 30 slots to allow for extension
        # and the number comes from the 'arguments' definition in
        # install/oddjob/etc/oddjobd.conf.d/oddjobd-ipa-trust.conf
        method_arguments = [forest_name]
        method_arguments.extend(method_options)
        method_arguments.extend([''] * (30 - len(method_arguments)))
        (_ret, _stdout, _stderr) = fetch_domains_method(*method_arguments)
    except dbus.DBusException as e:
        logger.error('Failed to call %s.fetch_domains helper.'
                     'DBus exception is %s.', DBUS_IFACE_TRUST, str(e))
        _ret = 2
        _stdout = '<not available>'
        _stderr = '<not available>'

    if _ret != 0:
        logger.error('Helper fetch_domains was called for forest %s, '
                     'return code is %d', forest_name, _ret)
        logger.error('Standard output from the helper:\n%s---\n', _stdout)
        logger.error('Error output from the helper:\n%s--\n', _stderr)
        raise errors.ServerCommandError(
            server=myapi.env.host,
            error=_('Fetching domains from trusted forest failed. '
                    'See details in the error_log')
        )
    return


@register()
class trust(LDAPObject):
    """
    Trust object.
    """
    trust_types = ('ad', 'ipa')
    container_dn = api.env.container_trusts
    object_name = _('trust')
    object_name_plural = _('trusts')
    object_class = ['ipaNTTrustedDomain', 'ipaIDObject']
    possible_objectclasses = ['ipaTrustObject']
    default_attributes = ['cn', 'ipantflatname', 'ipanttrusteddomainsid',
                          'ipanttrusttype', 'ipanttrustattributes',
                          'ipanttrustdirection', 'ipanttrustpartner',
                          'ipanttrustforesttrustinfo',
                          'ipanttrustposixoffset',
                          'ipantsupportedencryptiontypes',
                          'ipantadditionalsuffixes',
                          'ipapartnertrusttype']
    search_display_attributes = ['cn', 'ipantflatname',
                                 'ipanttrusteddomainsid', 'ipanttrusttype',
                                 'ipanttrustattributes',
                                 'ipantadditionalsuffixes']
    managed_permissions = {
        'System: Read Trust Information': {
            # Allow reading of attributes needed for SSSD subdomains support
            'non_object': True,
            'ipapermlocation': DN(container_dn, api.env.basedn),
            'replaces_global_anonymous_aci': True,
            'ipapermbindruletype': 'all',
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {
                'cn', 'objectclass',
                'ipantflatname', 'ipantsecurityidentifier',
                'ipanttrusteddomainsid', 'ipanttrustpartner',
                'ipantsidblacklistincoming', 'ipantsidblacklistoutgoing',
                'ipanttrustdirection', 'ipantadditionalsuffixes',
                'ipapartnertrusttype',
            },
        },

        'System: Read system trust accounts': {
            'non_object': True,
            'ipapermlocation': DN(container_dn, api.env.basedn),
            'replaces_global_anonymous_aci': True,
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {
                'uidnumber', 'gidnumber', 'krbprincipalname'
            },
            'default_privileges': {'ADTrust Agents'},
        },
    }

    label = _('Trusts')
    label_singular = _('Trust')

    takes_params = (
        Str('cn',
            cli_name='realm',
            label=_('Realm name'),
            primary_key=True,
        ),
        Str('ipantflatname',
            cli_name='flat_name',
            label=_('Domain NetBIOS name'),
            flags=['no_create', 'no_update']),
        Str('ipanttrusteddomainsid',
            cli_name='sid',
            label=_('Domain Security Identifier'),
            flags=['no_create', 'no_update']),
        Str('ipantsidblacklistincoming*',
            cli_name='sid_blacklist_incoming',
            label=_('SID blocklist incoming'),
            flags=['no_create']),
        Str('ipantsidblacklistoutgoing*',
            cli_name='sid_blacklist_outgoing',
            label=_('SID blocklist outgoing'),
            flags=['no_create']),
        Str('trustdirection',
            label=_('Trust direction'),
            flags={'virtual_attribute', 'no_create', 'no_update', 'no_search'},
        ),
        Str('trusttype',
            label=_('Trust type'),
            flags={'virtual_attribute', 'no_create', 'no_update', 'no_search'},
        ),
        Str('truststatus',
            label=_('Trust status'),
            flags={'virtual_attribute', 'no_create', 'no_update', 'no_search'},
        ),
        Str('ipantadditionalsuffixes*',
            cli_name='upn_suffixes',
            label=_('UPN suffixes'),
            flags={'no_create', 'no_search'},
        ),
        Str('ipanttrusttlnexclusions*',
            cli_name='tln_exclusions',
            label=_('Forest trust namespace collision exclusions'),
            flags={'no_create', 'no_search'},
            ),
    )

    def validate_sid_blocklists(self, entry_attrs):
        if not _bindings_installed:
            # SID validator is not available, return
            # Even if invalid SID gets in the trust entry, it won't crash
            # the validation process as it is translated to SID S-0-0
            return
        for attr in ('ipantsidblacklistincoming', 'ipantsidblacklistoutgoing'):
            values = entry_attrs.get(attr)
            if not values:
                continue
            for value in values:
                if not ipaserver.dcerpc.is_sid_valid(value):
                    err = _("invalid SID: {SID}").format(SID=value)
                    raise errors.ValidationError(name=attr, error=err)

    def get_other_trusted_domains(self, ldap, own_dn):
        """
        Fetch {'cn', 'suffixes', 'exclusions'} for every ipaNTTrustedDomain
        entry (root trust or subordinate domain) that does NOT belong to
        the trust rooted at own_dn, for namespace collision checking.
        """
        entries, _truncated = ldap.find_entries(
            base_dn=DN(self.api.env.container_trusts, self.api.env.basedn),
            filter='(objectclass=ipaNTTrustedDomain)',
            attrs_list=['cn', 'ipantadditionalsuffixes',
                        'ipanttrusttlnexclusions'],
            scope=SCOPE_SUBTREE,
        )

        result = []
        for entry in entries:
            # DN.endswith() compares whole RDN components (and is
            # already case-insensitive), unlike a hand-rolled string
            # suffix check -- this also covers the exact-match case
            # (entry.dn == own_dn), since a DN trivially "ends with"
            # itself.
            if entry.dn.endswith(own_dn):
                continue
            result.append({
                'cn': entry.single_value.get('cn'),
                'suffixes': list(entry.get('ipantadditionalsuffixes') or []),
                'exclusions': list(
                    entry.get('ipanttrusttlnexclusions') or []),
            })
        return result

    def get_dn(self, *keys, **kwargs):
        trust_type = kwargs.get('trust_type')

        sdn = [('cn', x) for x in keys]
        sdn.reverse()

        if trust_type is None:
            ldap = self.backend
            trustfilter = ldap.make_filter({
                'objectclass': ['ipaNTTrustedDomain', 'ipaIDObject'],
                'cn': [keys[-1]]},
                rules=ldap.MATCH_ALL
            )

            # more type of objects can be located in subtree (for example
            # cross-realm principals). we need this attr do detect trust
            # entries
            trustfilter = ldap.combine_filters(
                (trustfilter, "ipaNTTrustPartner=*"),
                rules=ldap.MATCH_ALL
            )

            try:
                result = ldap.get_entries(
                    DN(self.container_dn, self.env.basedn),
                    ldap.SCOPE_SUBTREE, trustfilter, ['']
                )
            except errors.NotFound:
                # pylint: disable=raising-bad-type, #4772
                raise self.handle_not_found(keys[-1])

            if len(result) > 1:
                raise errors.OnlyOneValueAllowed(attr='trust domain')

            return result[0].dn

        return make_trust_dn(self.env, trust_type, DN(*sdn))

    def warning_if_ad_trust_dom_have_missing_SID(self, result, **options):
        """Due bug https://fedorahosted.org/freeipa/ticket/5665 there might be
        AD trust domain without generated SID, warn user about it.
        """
        ldap = self.api.Backend.ldap2

        try:
            entries, _truncated = ldap.find_entries(
                base_dn=DN(self.api.env.container_adtrusts,
                           self.api.env.basedn),
                scope=ldap.SCOPE_ONELEVEL,
                attrs_list=['cn'],
                # trusts to other IPA deployments have no domain SID by design
                filter='(&(ipaNTTrustPartner=*)'
                       '(!(ipaNTSecurityIdentifier=*))'
                       '(!(|(ipaPartnerTrustType=%d)'
                       '(ipaPartnerTrustType=%d)'
                       '(ipaPartnerTrustType=%d))))' % (
                           ipatrust_encode_type('ipa', 1),
                           ipatrust_encode_type('ipa', 2),
                           ipatrust_encode_type('ipa', 3)),
            )
        except errors.NotFound:
            pass
        else:
            for entry in entries:
                add_message(
                    options['version'],
                    result,
                    BrokenTrust(domain=entry.single_value['cn'])
                )


@register()
class trust_add(LDAPCreate):
    __doc__ = _('''
Add new trust to use.

This command establishes trust relationship to another domain
which becomes 'trusted'. As result, users of the trusted domain
may access resources of this domain.

Trusts to Active Directory domains as well as to other IPA
deployments are supported. The type of the remote deployment is
detected automatically, so --type is usually not required; specify
it explicitly only if the automatic detection is not possible or
you want to override it.

The command can be safely run multiple times against the same domain,
this will cause change to trust relationship credentials on both
sides.

When the trusted IPA administrator uses a one-time password, provide
--otp and --ca-chain. Obtain and verify the remote CA chain in advance;
it anchors secure Kerberos authentication to that deployment.

A trust to another IPA deployment needs no credentials of that deployment
when its administrator invites this one: they run ipa trust-invite there
and give you the invitation, and you run
  ipa trust-add DOMAIN --kuipa-invitation --server=SERVER
on a server here, SERVER being a server of the other deployment. The
kuipa daemons of both deployments then agree on the shared secret and
the requested trust direction. This deployment records the trust and
prints a confirmation code; the deployment that issued the invitation
holds the trust pending until its administrator confirms it. Tell them
the code yourself, by a channel where they know it is you (it need not be
secret). To finish the trust there, they run
  ipa trust-add DOMAIN --type ipa --kuipa-confirm CODE
which records the trust if the code matches, and sets the ID range of the
users of the trusted domain. A code that does not match records nothing:
check the code and the domain, and if they are right, someone else may
have used the invitation. Without --kuipa-confirm,
ipa trust-add DOMAIN --type ipa only sets the ID range of a trust kuipa
already recorded; it does not change the trust secret when no credentials
or secret are given.

Note that if the command was previously run with a specific range type,
or with automatic detection of the range type, and you want to configure a
different range type, you may need to delete first the ID range using
ipa idrange-del before retrying the command with the desired range type.
    ''')

    range_types = {
        'ipa-ad-trust': str(_('Active Directory domain range')),
        'ipa-ad-trust-posix': str(_('Active Directory trust range with '
                                         'POSIX attributes')),
                  }

    takes_options = LDAPCreate.takes_options + (
        _trust_add_type_option,
        Str('realm_admin?',
            cli_name='admin',
            label=_("Trusted domain administrator"),
            ),
        Password('realm_passwd?',
                 cli_name='password',
                 label=_("Trusted domain administrator's password"),
                 confirm=False,
                 ),
        Password('otp?',
                 label=_("Trusted domain administrator's one-time password"),
                 confirm=False,
                 ),
        Str('ca_chain?',
            cli_name='ca_chain',
            noextrawhitespace=False,
            label=_('PEM file with the CA chain of the trusted IPA '
                    'deployment'),
            ),
        Str('realm_server?',
            cli_name='server',
            label=_('Domain controller for the Active Directory domain '
                    'or server of the IPA deployment (required with '
                    '--kuipa-invitation or IPA --trust-secret)'),
            ),
        Str('trusted_sid?',
            cli_name='trusted_sid',
            label=_('SID of the trusted IPA domain (with --type ipa and '
                    '--trust-secret)'),
            ),
        Str('trusted_ranges*',
            cli_name='trusted_range',
            label=_('POSIX ID range of the trusted IPA domain, BASE:SIZE, '
                    'which is made the range of its users (with --type ipa '
                    'and --trust-secret)'),
            ),
        Password('kuipa_invitation?',
                 cli_name='kuipa_invitation',
                 label=_('Trust invitation issued by the trusted IPA '
                         'deployment with ipa trust-invite'),
                 confirm=False,
                 ),
        Str('kuipa_confirm?',
            cli_name='kuipa_confirm',
            label=_('Confirmation code, NNNN-NNNN, that the trusted IPA '
                    'deployment printed when it used the invitation of '
                    'this deployment'),
            ),
        Password('trust_secret?',
                 cli_name='trust_secret',
                 label=_('Shared secret for the trust'),
                 confirm=False,
                 ),
        Int('base_id?',
            cli_name='base_id',
            label=_('First Posix ID of the range reserved for the '
                    'trusted domain'),
            ),
        Int('range_size?',
            cli_name='range_size',
            label=_('Size of the ID range reserved for the trusted domain')
            ),
        StrEnum('range_type?',
                label=_('Range type'),
                cli_name='range_type',
                doc=_('Type of trusted domain ID range, one of allowed ' +
                      'values'),
                values=sorted(range_types),
                ),
        Bool('bidirectional?',
             label=_('Two-way trust'),
             cli_name='two_way',
             doc=(_('Establish bi-directional trust. By default trust is '
                    'inbound one-way only.')),
             default=False,
             ),
        Bool('outbound?',
             label=_('Outbound one-way trust'),
             doc=_('Establish the outbound half of an IPA trust with a '
                   'shared secret.'),
             default=False,
             ),
        Bool('external?',
             label=_('External trust'),
             cli_name='external',
             doc=_('Establish external trust to a domain in another forest. '
                   'The trust is not transitive beyond the domain.'),
             default=False,
             ),
    )

    msg_summary = _('Added trust for realm "%(value)s"')
    msg_summary_existing = _('Re-established trust to domain "%(value)s"')
    msg_summary_kuipa = _(
        'Added trust for realm "%(value)s". Confirmation code: %(code)s. '
        'Give it to the administrator of %(value)s, who completes the trust '
        'with: ipa trust-add %(local)s --type ipa --kuipa-confirm %(code)s')

    def _format_trust_attrs(self, result, **options):

        # Format the output into human-readable values
        attributes = int(result['result'].get('ipanttrustattributes', [0])[0])

        if not options.get('raw', False):
            result['result']['trusttype'] = [trust_type_string(
                result['result']['ipanttrusttype'][0], attributes)]
            result['result']['trustdirection'] = [trust_direction_string(
                result['result']['ipanttrustdirection'][0])]
            result['result']['truststatus'] = [trust_status_string(
                result['verified'])]

        if attributes:
            result['result'].pop('ipanttrustattributes', None)

        result['result'].pop('ipanttrustauthoutgoing', None)
        result['result'].pop('ipanttrustauthincoming', None)

    def execute(self, *keys, **options):
        try:
            return self._execute(*keys, **options)
        except Exception as e:
            if getattr(context, 'otp_trust_remote', None):
                remote, local = context.otp_trust_remote
                raise _otp_cleanup_error(e, remote, local) from e
            raise
        finally:
            if hasattr(context, 'otp_trust_remote'):
                del context.otp_trust_remote

    def _execute(self, *keys, **options):
        # the user must have the Replication Administrators privilege
        privilege = 'Replication Administrators'
        op_account = getattr(context, 'principal', None)
        if not principal_has_privilege(self.api, op_account, privilege):
            raise errors.ACIError(
                info=_("not allowed to remotely add agent"))

        ldap = self.obj.backend

        full_join, options['trust_type'] = self.validate_options(
            *keys, **options)
        if options['trust_type'] == 'ipa':
            require_ipa_trust_domain_level(self.api)
        old_range, range_name, dom_sid = self.validate_range(*keys, **options)

        # Dispatch to the correct trust establishing procedure
        if options['trust_type'] == 'ad':
            # The AD path relies on the local Samba/AD trust machinery
            # (DCE RPC trust services, ipasam); the IPA-to-IPA path is
            # native (ipaserver/ipa_trust_kdb.py) and never
            # touches Samba
            verify_samba_component_presence(ldap, self.api)
            result = self.execute_ad(full_join, *keys, **options)
        else:
            result = self.execute_ipa(full_join, *keys, **options)

        if dom_sid is None and options['trust_type'] == 'ipa':
            # kuipad records the SID of the trusted domain, when it has one,
            # in the TDO; the SID is what the range is tied to
            try:
                tdo = ldap.get_entry(self.obj.get_dn(keys[-1]),
                                     ['ipanttrusteddomainsid'])
                dom_sid = tdo.single_value.get('ipanttrusteddomainsid')
            except errors.NotFound:
                pass

        discovered = result.pop('_ranges', [])
        if options['trust_type'] == 'ipa' and not options.get('base_id'):
            # the POSIX ranges of the trusted deployment, as given, as the
            # other side told them, or as kuipa learned them
            discovered = (
                [parse_id_range(r) for r in options.get('trusted_ranges', ())]
                or discovered
                or kuipa_partner_ranges(ldap, keys[-1]))

        if old_range:
            pass
        elif dom_sid is None:
            # idrange-add takes a range of a trusted domain only with the
            # domain's SID: the range of its users has to be created by
            # other means.
            add_message(
                options['version'], result,
                messages.ExternalCommandOutput(
                    line=_('No ID range was created for %s: the trusted '
                           'IPA domain has no known SID') % keys[-1]))
        elif discovered:
            add_trusted_ipa_ranges(self.api, range_name, dom_sid, discovered)
        else:
            # Store the created range type, since for POSIX trusts no
            # ranges for the subdomains should be added, POSIX attributes
            # provide a global mapping across all subdomains
            add_range(
                self.api, self.trustinstance, range_name, dom_sid,
                *keys, **options
            )

        attrs_list = self.obj.default_attributes + ['objectclass']
        if options.get('all', False):
            attrs_list.append('*')

        trust_filter = "cn=%s" % result['value']
        trusts, _truncated = ldap.find_entries(
            base_dn=DN(self.api.env.container_trusts, self.api.env.basedn),
            filter=trust_filter,
            attrs_list=attrs_list
        )

        result['result'] = entry_to_dict(trusts[0], **options)

        direction = (TRUST_BIDIRECTIONAL if options.get('bidirectional')
                     else TRUST_ONEWAY)
        if options['trust_type'] == 'ipa':
            direction = int(trusts[0].single_value['ipanttrustdirection'])
        trusts[0]['ipapartnertrusttype'] = ipatrust_encode_type(
            options['trust_type'], direction)
        if 'ipatrustobject' not in [
                oc.lower() for oc in trusts[0]['objectclass']]:
            trusts[0]['objectclass'].append('ipatrustobject')
        try:
            ldap.update_entry(trusts[0])
        except errors.EmptyModlist:
            # kuipad recorded the trust with its type already set
            pass
        del trusts[0]['objectclass']

        # Fetch topology of the trust forest -- we need always to do it
        # for AD trusts, regardless of the type of idranges associated with it
        # Note that add_new_domains_from_trust will add needed ranges for
        # the algorithmic ID mapping case.
        if (
            options.get('trust_type') == 'ad'
            and options.get('trust_secret') is None
        ):

            if options.get('bidirectional'):
                # Bidirectional trust allows us to use cross-realm TGT,
                # so we can run the call under original user's credentials
                res = fetch_domains_from_trust(self.api, self.trustinstance,
                                               **options)
                add_new_domains_from_trust(
                    self.api, self.trustinstance, result['result'], res,
                    **options)
            else:
                # One-way trust is more complex. We don't have cross-realm TGT
                # and cannot use IPA principals to authenticate against AD.
                # Instead, we have to use our trusted domain object's (TDO)
                # account in AD. Access to the credentials is limited and IPA
                # framework cannot access it directly.  Instead, we call out to
                # oddjobd-activated higher privilege process that will use TDO
                # object credentials to authenticate to AD with Kerberos,
                # run DCE RPC calls to do discovery and will call
                # add_new_domains_from_trust() on its own.
                # We only pass through the realm_server option because we need
                # to reach the specified Active Directory domain controller
                # No need to pass through admin credentials as we have TDO
                # credentials at this point already
                fetch_trusted_domains_over_dbus(self.api, result['value'],
                                                realm_server=options.get(
                                                    'realm_server', None))

        # Format the output into human-readable values unless `--raw` is given
        self._format_trust_attrs(result, **options)
        del result['verified']

        return result

    def validate_options(self, *keys, **options):
        trusted_realm_domain = keys[-1]

        if not _murmur_installed and 'base_id' not in options:
            raise errors.ValidationError(
                name=_('missing base_id'),
                error=_(
                    'pysss_murmur is not available on the server '
                    'and no base-id is given.'
                )
            )

        # Detect domain or realm clash with the remote deployment
        local_realm = getattr(self.api.env, 'realm', None)
        if (self.api.env.domain.lower() == trusted_realm_domain.lower()
                or (local_realm
                    and local_realm.upper() == trusted_realm_domain.upper())):
            raise errors.ValidationError(
                name=_('domain'),
                error=_('Cannot establish a trust to a deployment in the '
                        'same domain as IPA. Such setup is not supported.')
            )

        self.realm_server = options.get('realm_server')
        self.realm_admin = options.get('realm_admin')
        self.realm_passwd = options.get('realm_passwd')

        if options.get('otp') is not None:
            if (not options['otp'] or not self.realm_admin
                    or not self.realm_passwd or options.get('trust_secret')
                    or options.get('kuipa_invitation')
                    or options.get('trusted_sid')
                    or options.get('trusted_ranges')
                    or options.get('outbound')
                    or options.get('trust_type') == 'ad'):
                raise errors.ValidationError(
                    name='otp',
                    error=_('OTP is only supported with IPA remote '
                            'administrator credentials, without a shared '
                            'secret, trusted SID or ranges, or invitation'))
            if not options.get('ca_chain'):
                raise errors.ValidationError(
                    name='ca_chain',
                    error=_('A trusted remote CA chain is required with '
                            '--otp'))

        # Resolve the trust type:
        #
        # 1. An explicit --type is accepted as given.
        # 2. Otherwise, probe the remote deployment's LDAP server to
        #    detect whether it is another IPA deployment or an Active
        #    Directory forest; the probe is plain LDAP and does not
        #    require Samba.
        # 3. If the probe is inconclusive, fall back to the Samba-based
        #    remote discovery when Samba is available.
        self.trustinstance = None
        if options.get('kuipa_invitation'):
            _validate_kuipa_invitation(trusted_realm_domain, **options)
            options['trust_type'] = 'ipa'
        if options.get('kuipa_confirm'):
            _validate_kuipa_confirm(**options)
            options['trust_type'] = 'ipa'
        if options.get('outbound') and (
                options.get('trust_type') != 'ipa'
                or not options.get('trust_secret')
                or options.get('bidirectional')
                or options.get('realm_admin')):
            raise errors.ValidationError(
                name='outbound',
                error=_('Outbound is only supported for a one-way IPA trust '
                        'with a shared secret'))
        remote_is_ipa = None
        if options.get('trust_type') is None:
            remote_type = ipa_trust_kdb.probe_remote_realm(
                trusted_realm_domain, self.realm_server)
            if remote_type is not None:
                remote_is_ipa = (remote_type == 'ipa')

        if remote_is_ipa is None and options.get('trust_type') is None:
            if options.get('otp') is not None:
                raise errors.ValidationError(
                    name='trust_type',
                    error=_('Unable to detect the remote deployment type; '
                            'specify --type ipa with --otp'))
            self.trustinstance = ipaserver.dcerpc.TrustDomainJoins(self.api)
            if not self.trustinstance.configured:
                raise errors.NotFound(
                    name=_('Trust setup'),
                    reason=_(
                        'Unable to determine the type of the remote '
                        'deployment %s. Please specify it explicitly '
                        'with the --type option (ad or ipa).'
                    ) % trusted_realm_domain
                )
            self.trustinstance.populate_remote_domain(
                trusted_realm_domain,
                self.realm_server,
                self.realm_admin,
                self.realm_passwd)
            remote_is_ipa = self.trustinstance.remote_domain.info.get(
                'is_ipa', False)

        if remote_is_ipa is not None:
            _resolve_trust_type(options, trusted_realm_domain, remote_is_ipa)
        else:
            options['trust_type'] = options.get('trust_type')

        if options.get('otp') is not None and options['trust_type'] != 'ipa':
            raise errors.ValidationError(
                name='otp', error=_('OTP is only supported for IPA trusts'))

        if options.get('trust_type') not in (None, 'ipa'):
            if options.get('trusted_sid'):
                raise errors.ValidationError(
                    name='trusted_sid',
                    error=_('The --trusted-sid option is only supported '
                            'for IPA-to-IPA trusts (--type ipa)'))
            if options.get('trusted_ranges'):
                raise errors.ValidationError(
                    name='trusted_ranges',
                    error=_('The --trusted-ranges option is only supported '
                            'for IPA-to-IPA trusts (--type ipa)'))

        # The AD path is Samba-based and needs the full information
        # about the remote domain
        if options['trust_type'] == 'ad':
            if self.trustinstance is None:
                self.trustinstance = ipaserver.dcerpc.TrustDomainJoins(
                    self.api)
                if not self.trustinstance.configured:
                    raise errors.NotFound(
                        name=_('AD Trust setup'),
                        reason=_(
                            'Cannot perform join operation without own '
                            'domain configured. Make sure you have run '
                            'ipa-adtrust-install on the IPA server first'
                        )
                    )
            if self.trustinstance.remote_domain is None:
                self.trustinstance.populate_remote_domain(
                    trusted_realm_domain,
                    self.realm_server,
                    self.realm_admin,
                    self.realm_passwd)

        # If domain name and realm does not match, IPA server is not be able
        # to establish trust with Active Directory.

        realm_not_matching_domain = (
            self.api.env.domain.upper() != self.api.env.realm
        )

        if options['trust_type'] == 'ad' and realm_not_matching_domain:
            raise errors.ValidationError(
                name=_('Realm-domain mismatch'),
                error=_('To establish trust with Active Directory, the '
                        'domain name and the realm name of the IPA server '
                        'must match')
                )

        # Obtain a list of IPA realm domains
        result = self.api.Command.realmdomains_show()['result']
        realm_domains = result['associateddomain']

        # Do not allow the AD's trusted realm domain in the list
        # of our realm domains
        if trusted_realm_domain.lower() in realm_domains:
            raise errors.ValidationError(
                name=_('AD Trust setup'),
                error=_(
                    'Trusted domain %(domain)s is included among '
                    'IPA realm domains. It needs to be removed '
                    'prior to establishing the trust. See the '
                    '"ipa realmdomains-mod --del-domain" command.'
                ) % dict(domain=trusted_realm_domain)
            )

        if self.realm_admin:
            names = self.realm_admin.split('@')

            if len(names) > 1:
                # realm admin name is in UPN format, user@realm, check that
                # realm is the same as the one that we are attempting to trust
                if trusted_realm_domain.lower() != names[-1].lower():
                    raise errors.ValidationError(
                        name=_('AD Trust setup'),
                        error=_(
                            'Trusted domain and administrator account use '
                            'different realms'
                        )
                    )
                self.realm_admin = names[0]

            if not self.realm_passwd:
                raise errors.ValidationError(
                    name=_('AD Trust setup'),
                    error=_('Realm administrator password should be specified')
                )

        ca_chain = options.get('ca_chain')
        if ca_chain is not None:
            if options.get('trust_type') not in (None, 'ipa'):
                raise errors.ValidationError(
                    name='ca_chain',
                    error=_('The --ca-chain option is only supported '
                            'for IPA-to-IPA trusts (--type ipa)'))

        if options.get('trusted_ranges') and (
                options.get('base_id') or options.get('range_size')):
            raise errors.ValidationError(
                name='trusted_ranges',
                error=_('Cannot be combined with --base-id or --range-size'))

        if options.get('trust_type') == 'ipa' and options.get('trusted_sid'):
            sid = options['trusted_sid']
            if not ipa_trust_kdb.DOMAIN_SID_RE.fullmatch(sid):
                raise errors.ValidationError(
                    name='trusted_sid',
                    error=_('Not the SID of a domain'))
            local_sid = domain_sid(self.api.Command.trustconfig_show)
            if local_sid and sid == local_sid:
                raise errors.ValidationError(
                    name='trusted_sid',
                    error=_('Cannot use the local domain SID as the '
                            'trusted domain SID'))

        if self.realm_admin:
            return True, options['trust_type']

        return False, options['trust_type']

    def validate_range(self, *keys, **options):
        # If a range for this trusted domain already exists,
        # '--base-id' or '--range-size' options should not be specified
        range_name = keys[-1].upper() + '_id_range'
        range_type = options.get('range_type')

        try:
            old_range = self.api.Command['idrange_show'](range_name, raw=True)
        except errors.NotFound:
            old_range = None

        if options.get('trust_type') == 'ad':
            if range_type and range_type not in ('ipa-ad-trust',
                                                 'ipa-ad-trust-posix'):
                raise errors.ValidationError(
                    name=_('id range type'),
                    error=_(
                        'Only the ipa-ad-trust and ipa-ad-trust-posix are '
                        'allowed values for --range-type when adding an AD '
                        'trust.'
                    ))

        if options.get('trust_type') == 'ipa':
            if range_type and range_type != 'ipa-ad-trust-posix':
                raise errors.ValidationError(
                    name=_('id range type'),
                    error=_(
                        'Only the ipa-ad-trust-posix is '
                        'allowed values for --range-type when adding an IPA '
                        'trust.'
                    ))

        base_id = options.get('base_id')
        range_size = options.get('range_size')

        if old_range and (base_id or range_size):
            raise errors.ValidationError(
                name=_('id range'),
                error=_(
                    'An id range already exists for this trust. '
                    'You should either delete the old range, or '
                    'exclude --base-id/--range-size options from the command.'
                )
            )
        if old_range and options.get('trust_type') == 'ipa' and options.get(
                'trusted_ranges'):
            raise errors.ValidationError(
                name=_('id range'),
                error=_(
                    'An id range already exists for this trust. '
                    'You should either delete the old range, or '
                    'exclude --trusted-ranges from the command.'
                )
            )

        # AD trusts require the SID of the remote domain, the remote
        # domain was already populated by validate_options. IPA-to-IPA
        # trusts have no domain SID.
        dom_sid = None
        if self.trustinstance is not None:
            if self.trustinstance.remote_domain is None:
                self.trustinstance.populate_remote_domain(
                    keys[-1],
                    self.realm_server,
                    self.realm_admin,
                    self.realm_passwd
                )
            dom_sid = self.trustinstance.remote_domain.info.get('sid', None)
            if dom_sid is None:
                raise errors.RemoteRetrieveError(
                    reason=_('Unable to read domain information, check {}'
                             ).format(paths.VAR_LOG_HTTPD_ERROR))

        if old_range:
            old_range_type = old_range['result']['iparangetype'][0]

            if dom_sid is not None:
                old_dom_sid = old_range['result']['ipanttrusteddomainsid'][0]
                if old_dom_sid != dom_sid:
                    raise errors.ValidationError(
                        name=_('range exists'),
                        error=_(
                            'ID range with the same name but different domain '
                            'SID already exists. The ID range for the new '
                            'trusted domain must be created manually.'
                        )
                    )

            if (options.get('trust_type') == 'ipa'
                    and old_range_type != 'ipa-ad-trust-posix'):
                raise errors.ValidationError(
                    name=_('range type'),
                    error=_(
                        'Existing ID range for an IPA trust must have type '
                        'ipa-ad-trust-posix (found %(type)s). Please remove '
                        'the old range first.'
                    ) % dict(type=old_range_type))

            if range_type and range_type != old_range_type:
                raise errors.ValidationError(
                    name=_('range type change'),
                    error=_('ID range for the trusted domain already '
                            'exists, but it has a different type. Please '
                            'remove the old range manually, or do not '
                            'enforce type via --range-type option.'))

        return old_range, range_name, dom_sid

    def execute_ad(self, full_join, *keys, **options):
        # Join domain using full credentials and with random trustdom
        # secret (will be generated by the join method)

        # First see if the trust is already in place
        # Force retrieval of the trust object by not passing trust_type
        try:
            dn = self.obj.get_dn(keys[-1])
        except errors.NotFound:
            dn = None

        trust_type = TRUST_ONEWAY
        if options.get('bidirectional', False):
            trust_type = TRUST_BIDIRECTIONAL

        # If we are forced to establish external trust, allow it
        if options.get('external', False):
            self.trustinstance.allow_behavior(TRUST_JOIN_EXTERNAL)

        # 1. Full access to the remote domain. Use admin credentials and
        # generate random trustdom password to do work on both sides
        if full_join:
            try:
                result = self.trustinstance.join_ad_full_credentials(
                    keys[-1],
                    self.realm_server,
                    self.realm_admin,
                    self.realm_passwd,
                    trust_type
                )
            except errors.NotFound:
                error_message = _("Unable to resolve domain controller for "
                                  "{domain} domain. "
                                  ).format(domain=keys[-1])
                instructions = []

                if dns_container_exists(self.obj.backend):
                    try:
                        dns_zone = self.api.Command.dnszone_show(
                            keys[-1])['result']

                        if (('idnsforwardpolicy' in dns_zone) and
                                dns_zone['idnsforwardpolicy'][0] == 'only'):

                            instructions.append(
                                _("Forward policy is defined for it in "
                                  "IPA DNS, perhaps forwarder points to "
                                  "incorrect host?")
                            )
                    except (errors.NotFound, KeyError):
                        _instruction = _(
                            "IPA manages DNS, please verify your DNS "
                            "configuration and make sure that service "
                            "records of the '{domain}' domain can be "
                            "resolved. Examples how to configure DNS "
                            "with CLI commands or the Web UI can be "
                            "found in the documentation. "
                        )
                        instructions.append(
                            _instruction.format(domain=keys[-1])
                        )
                else:
                    _instruction = _(
                        "Since IPA does not manage DNS records, ensure "
                        "DNS is configured to resolve '{domain}' "
                        "domain from IPA hosts and back."
                    )
                    instructions.append(
                        _instruction.format(domain=keys[-1])
                    )
                raise errors.NotFound(
                    reason=error_message,
                    instructions=instructions
                )

            if result is None:
                raise errors.ValidationError(
                    name=_('AD Trust setup'),
                    error=_('Unable to verify write permissions to the AD')
                )

            ret = dict(
                value=pkey_to_value(
                    self.trustinstance.remote_domain.info['dns_domain'],
                    options),
                verified=result['verified']
            )
            if dn:
                ret['summary'] = self.msg_summary_existing % ret
            return ret

        # 2. We don't have access to the remote domain and trustdom password
        # is provided. Do the work on our side and inform what to do on remote
        # side.
        if options.get('trust_secret'):
            result = self.trustinstance.join_ad_ipa_half(
                keys[-1],
                self.realm_server,
                options['trust_secret'],
                trust_type
            )
            ret = dict(
                value=pkey_to_value(
                    self.trustinstance.remote_domain.info['dns_domain'],
                    options),
                verified=result['verified']
            )
            if dn:
                ret['summary'] = self.msg_summary_existing % ret
            return ret
        else:
            raise errors.ValidationError(
                name=_('AD Trust setup'),
                error=_('Not enough arguments specified to perform trust '
                        'setup'))

    def execute_ipa(self, full_join, *keys, **options):
        # Establish the local half of the IPA-to-IPA trust natively,
        # without Samba: the trusted domain object, the set of
        # cross-realm Kerberos principals and their keys, see
        # ipaserver/ipa_trust_kdb.py. The remote deployment's
        # own half is configured through its IPA API with the given
        # administrator credentials instead of the DCE RPC trust
        # services another IPA deployment does not provide.
        domain = keys[-1]

        # First see if the trust is already in place
        try:
            dn = self.obj.get_dn(domain)
        except errors.NotFound:
            dn = None

        if options.get('kuipa_invitation'):
            # kuipad here and kuipad of the other deployment derive the
            # shared secret between them and record the trust on each side:
            # the trusted domain object and the cross-realm principals,
            # in the layout of ipa_trust_kdb.py. Nothing is left to do
            # locally but the ID range.
            code = kuipa_establish_trust(options['kuipa_invitation'],
                                         options['realm_server'],
                                         options.get('bidirectional', False))
            try:
                self.obj.get_dn(domain)
            except errors.NotFound:
                raise errors.ExecutionError(
                    message=_('The trust was established, but the realm '
                              'that issued the invitation does not '
                              'advertise the domain %s') % domain)
            ret = dict(value=pkey_to_value(domain, options), verified=True)
            ret['summary'] = self.msg_summary_kuipa % dict(
                value=ret['value'], code=code, local=self.api.env.domain)
            return ret

        if options.get('kuipa_confirm'):
            # The other deployment used our invitation; kuipad here holds
            # the trust pending until the code it printed confirms it.
            # kuipad refuses to replace a trust it did not record.
            kuipa_confirm_trust(
                domain, _normalize_kuipa_code(options['kuipa_confirm']))
            return dict(value=pkey_to_value(domain, options), verified=True)

        trust_secret = options.get('trust_secret')
        if trust_secret is None and not full_join:
            # Nothing to record: the other deployment's kuipad recorded
            # the trust here when it was invited by ipa trust-invite;
            # only the ID range and the trust type remain to be set.
            if dn is None:
                raise errors.ValidationError(
                    name=_('IPA Trust setup'),
                    error=_('Not enough arguments specified to perform '
                            'trust setup: give the administrator '
                            'credentials, a trust secret or an invitation'))
            return dict(value=pkey_to_value(domain, options), verified=True)

        # By default the trust is inbound one-way (the remote
        # deployment trusts us), the same as for AD trusts
        direction = (ipa_trust_kdb.LSA_TRUST_DIRECTION_OUTBOUND
                     if options.get('outbound')
                     else ipa_trust_kdb.LSA_TRUST_DIRECTION_INBOUND)
        if options.get('bidirectional', False):
            direction |= ipa_trust_kdb.LSA_TRUST_DIRECTION_OUTBOUND

        # With the administrator credentials the secret is generated here
        # and handed to the other deployment; --trust-secret gives it
        if trust_secret is None:
            trust_secret = secrets.token_urlsafe(32)

        remote_ranges = []

        def local_half(sid, ranges=()):
            remote_ranges.extend(ranges)
            ipa_trust_kdb.establish_ipa_trust(
                self.api,
                domain,
                trust_secret,
                direction,
                external=bool(options.get('external', False)),
                sid=sid)

        if not full_join:
            sid = options.get('trusted_sid')
            if sid is not None and not ipa_trust_kdb.DOMAIN_SID_RE.fullmatch(
                    sid):
                raise errors.ValidationError(
                    name='trusted_sid',
                    error=_('Not the SID of a domain'))
            ipa_trust_kdb.verify_remote_ipa_level(
                domain, self.realm_server, options.get('ca_chain'))
            local_half(sid)
            # Shared-secret flow: only the local half is configured here,
            # the other side receives the secret out of band
            return dict(
                value=pkey_to_value(domain, options),
                verified=False
            )

        # Configure the remote deployment's own half of the trust
        # (trust object, cross-realm principals and the ID range that
        # maps our domain) through its own IPA API
        imported_certs = configure_remote_ipa_half(
            domain,
            self.realm_server,
            self.realm_admin,
            self.realm_passwd,
            self.api.env.domain,
            self.api.env.host,
            trust_secret,
            bool(options.get('bidirectional', False)),
            options.get('ca_chain'),
            local_half=local_half,
            local_sid=domain_sid(self.api.Command.trustconfig_show),
            local_ranges=local_id_ranges(self.api.Command.idrange_find),
            otp=options.get('otp'))
        if options.get('otp') is not None:
            context.otp_trust_remote = (domain, self.api.env.domain)

        ret = dict(
            value=pkey_to_value(domain, options),
            verified=True,
            # taken out again by execute(): the ranges of the other side
            _ranges=remote_ranges
        )
        if imported_certs:
            fingerprints = ', '.join(
                hashlib.sha256(
                    cert.public_bytes(x509.Encoding.DER)).hexdigest()
                for cert in imported_certs)
            ret['summary'] = (
                _('Trusted CA chain of %(domain)s imported (%(count)d '
                  'certificate(s), SHA-256 fingerprints: '
                  '%(fingerprints)s). Run ipa-certupdate on every '
                  'server, replica and enrolled client of this '
                  'deployment so they trust %(domain)s KDC '
                  'certificates.')
                % dict(domain=domain, count=len(imported_certs),
                       fingerprints=fingerprints))
        elif dn:
            ret['summary'] = self.msg_summary_existing % ret
        return ret


@register()
class trust_invite(Command):
    __doc__ = _('''
    Invite another IPA deployment to establish a trust with this one.

    The invitation is a one-time secret that is valid for the given number of
    days. Give it to an administrator of the other deployment over a channel
    you trust, as you would an enrollment string. They use it with
    ipa trust-add --kuipa-invitation on a server of their deployment, which
    needs no credentials of this one. By default the other deployment trusts
    this one; use --two-way on both commands for a two-way trust. Their
    command prints a confirmation code: once they have told it to you, run
    ipa trust-add DOMAIN --type ipa --kuipa-confirm CODE here, which records
    the trust and sets the ID range. Until then this deployment does not
    use the trust.

    EXAMPLES:

     Create an invitation for another IPA deployment, valid for two days:
       ipa trust-invite --days=2
    ''')

    takes_options = (
        Int('days?',
            label=_('Days the invitation is valid'),
            minvalue=1,
            default=7,
            autofill=True,
            ),
        Bool('bidirectional?',
             label=_('Two-way trust'),
             cli_name='two_way',
             default=False,
             ),
    )
    has_output = (
        output.summary,
        output.Output('invitation', str, _('Trust invitation')),
    )

    def execute(self, **options):
        privilege = 'Replication Administrators'
        op_account = getattr(context, 'principal', None)
        if not principal_has_privilege(self.api, op_account, privilege):
            raise errors.ACIError(
                info=_("not allowed to invite a trust"))
        require_ipa_trust_domain_level(self.api)
        days = options['days']
        invitation = kuipa_oddjob(
            'kuipa_trust_invitation', days,
            'true' if options.get('bidirectional') else 'false')
        if not KUIPA_INVITATION_RE.fullmatch(invitation):
            raise errors.ExecutionError(
                message=_('kuipa returned something that is not a trust '
                          'invitation'))
        return dict(
            summary=ngettext(
                'Trust invitation, valid for %(count)d day',
                'Trust invitation, valid for %(count)d days', days
            ) % dict(count=days),
            invitation=invitation)


def kuipa_partner_ranges(ldap, domain):
    """The POSIX ID ranges the kuipa partner `domain` advertised, as
    (first ID, size) pairs; none without kuipa, a partner or ranges"""
    dn = DN(('cn', 'trusts'), ('cn', 'kuipa'), ('cn', 'etc'),
            api.env.basedn)
    try:
        entry = ldap.get_entry(dn, ['ipakutrustedrealm'])
    except errors.NotFound:
        return []
    for value in entry.get('ipakutrustedrealm', []):
        try:
            partner = json.loads(value)
            if partner['domain'].lower() != domain.lower():
                continue
            return [(int(r['base']), int(r['size']))
                    for r in partner.get('ranges', [])]
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return []


def forget_kuipa_partner(ldap, domain):
    """Stop kuipa from advertising a trust that no longer exists.

    kuipa keeps a description of every partner next to the trusted domain
    object it records; hosts install the realm of each one at their next
    kuipa trusted-realms. Nothing to do without kuipa or without a partner.
    """
    dn = DN(('cn', 'trusts'), ('cn', 'kuipa'), ('cn', 'etc'),
            api.env.basedn)
    try:
        entry = ldap.get_entry(dn, ['ipakutrustedrealm'])
    except errors.NotFound:
        return
    values = list(entry.get('ipakutrustedrealm', []))

    def is_partner(value):
        try:
            return json.loads(value)['domain'].lower() == domain.lower()
        except (ValueError, KeyError, TypeError, AttributeError):
            return False

    keep = [value for value in values if not is_partner(value)]
    if len(keep) != len(values):
        entry['ipakutrustedrealm'] = keep
        ldap.update_entry(entry)


@register()
class trust_del(LDAPDelete):
    __doc__ = _('Delete a trust.')

    msg_summary = _('Deleted trust "%(value)s"')

    def post_callback(self, ldap, dn, *keys, **options):
        forget_kuipa_partner(ldap, keys[-1])
        return True


@register()
class trust_mod(LDAPUpdate):
    __doc__ = _("""
    Modify a trust (for future use).

    Currently only the default option to modify the LDAP attributes is
    available. More specific options will be added in coming releases.
    """)

    msg_summary = _('Modified trust "%(value)s" '
                    '(change will be effective in 60 seconds)')

    def pre_callback(self, ldap, dn, e_attrs, attrs_list, *keys, **options):
        assert isinstance(dn, DN)

        self.obj.validate_sid_blocklists(e_attrs)

        new_suffixes = e_attrs.get('ipantadditionalsuffixes')
        new_exclusions = e_attrs.get('ipanttrusttlnexclusions')
        suffixes_changed = new_suffixes is not None
        exclusions_changed = new_exclusions is not None

        if _bindings_installed and (suffixes_changed or exclusions_changed):
            try:
                current = ldap.get_entry(
                    dn,
                    ['ipantadditionalsuffixes', 'ipanttrusttlnexclusions'])
            except errors.NotFound:
                current = {}

            current_suffixes = list(
                current.get('ipantadditionalsuffixes') or [])
            current_exclusions = list(
                current.get('ipanttrusttlnexclusions') or [])

            if suffixes_changed:
                suffixes = new_suffixes
            else:
                suffixes = current_suffixes

            if exclusions_changed:
                exclusions = new_exclusions
            else:
                exclusions = current_exclusions

            domain_name = dn[0]['cn']
            other_trusts = self.obj.get_other_trusted_domains(ldap, dn)

            collision = ipaserver.dcerpc.find_namespace_collision(
                [domain_name] + list(suffixes), list(exclusions),
                other_trusts)
            if collision is not None:
                candidate, other_cn, _other_name = collision
                raise errors.TrustTopologyConflictError(
                    forest=domain_name,
                    conflict=other_cn,
                    domains=[candidate])

            # build_forest_trust_info_blob() embeds a fresh timestamp on
            # every call, so comparing built blob bytes against the
            # stored blob would never match. Compare the actual values
            # instead, and skip the rebuild (and the LDAP write it
            # causes) when they're unchanged -- e.g. an idempotent
            # automation run that always resends the same suffixes or
            # exclusions. Attribute equality is case-insensitive
            # (EQUALITY caseIgnoreMatch), so compare lowercased sets.
            suffixes_set = {s.lower() for s in suffixes}
            current_suffixes_set = {s.lower() for s in current_suffixes}
            exclusions_set = {e.lower() for e in exclusions}
            current_exclusions_set = {e.lower() for e in current_exclusions}
            namespace_data_changed = any([
                suffixes_set != current_suffixes_set,
                exclusions_set != current_exclusions_set,
            ])

            if namespace_data_changed:
                e_attrs['ipanttrustforesttrustinfo'] = [
                    ipaserver.dcerpc.build_forest_trust_info_blob(
                        domain_name, suffixes, exclusions)]

        return dn


@register()
class trust_find(LDAPSearch):
    __doc__ = _('Search for trusts.')
    has_output_params = (LDAPSearch.has_output_params +
                         (Str('ipanttrusttype'), Str('ipanttrustattributes')))

    msg_summary = ngettext(
        '%(count)d trust matched', '%(count)d trusts matched', 0
    )

    # Since all trusts types are stored within separate containers
    # under 'cn=trusts', search needs to be done on a sub-tree scope
    def pre_callback(self, ldap, filters, attrs_list,
                     base_dn, scope, *args, **options):
        # list only trust, not trust domains
        return (filters, base_dn, ldap.SCOPE_SUBTREE)

    def execute(self, *args, **options):
        result = super(trust_find, self).execute(*args, **options)

        self.obj.warning_if_ad_trust_dom_have_missing_SID(result, **options)

        return result

    def post_callback(self, ldap, entries, truncated, *args, **options):
        if options.get('pkey_only', False):
            return truncated

        for attrs in entries:
            # Translate ipanttrusttype to trusttype if --raw not used
            trust_type = attrs.single_value.get('ipanttrusttype', None)
            attributes = attrs.single_value.get('ipanttrustattributes', 0)
            if not options.get('raw', False) and trust_type is not None:
                attrs['trusttype'] = [
                    trust_type_string(trust_type, attributes)
                ]
                del attrs['ipanttrusttype']
                if attributes:
                    del attrs['ipanttrustattributes']

        return truncated


@register()
class trust_show(LDAPRetrieve):
    __doc__ = _('Display information about a trust.')
    has_output_params = (LDAPRetrieve.has_output_params +
                         (Str('ipanttrusttype'),
                          Str('ipanttrustdirection'),
                          Str('ipanttrustattributes')))

    def execute(self, *keys, **options):
        result = super(trust_show, self).execute(*keys, **options)

        self.obj.warning_if_ad_trust_dom_have_missing_SID(result, **options)

        return result

    def post_callback(self, ldap, dn, e_attrs, *keys, **options):

        assert isinstance(dn, DN)
        # Translate ipanttrusttype to trusttype
        # and ipanttrustdirection to trustdirection
        # if --raw not used

        if not options.get('raw', False):
            trust_type = e_attrs.single_value.get('ipanttrusttype', None)
            attributes = e_attrs.single_value.get('ipanttrustattributes', 0)
            if trust_type is not None:
                e_attrs['trusttype'] = [
                    trust_type_string(trust_type, attributes)
                ]
                del e_attrs['ipanttrusttype']

            dir_str = e_attrs.single_value.get('ipanttrustdirection', None)
            if dir_str is not None:
                e_attrs['trustdirection'] = [trust_direction_string(dir_str)]
                del e_attrs['ipanttrustdirection']

            if attributes:
                del e_attrs['ipanttrustattributes']

        return dn


_trustconfig_dn = {
    'ad': DN(('cn', api.env.domain),
              api.env.container_cifsdomains, api.env.basedn),
}


@register()
class trustconfig(LDAPObject):
    """
    Trusts global configuration object
    """
    object_name = _('trust configuration')
    default_attributes = [
        'cn', 'ipantsecurityidentifier', 'ipantflatname', 'ipantdomainguid',
        'ipantfallbackprimarygroup',
    ]

    label = _('Global Trust Configuration')
    label_singular = _('Global Trust Configuration')

    takes_params = (
        Str('cn',
            label=_('Domain'),
            flags=['no_update'],
        ),
        Str('ipantsecurityidentifier',
            label=_('Security Identifier'),
            flags=['no_update'],
        ),
        Str('ipantflatname',
            label=_('NetBIOS name'),
            flags=['no_update'],
        ),
        Str('ipantdomainguid',
            label=_('Domain GUID'),
            flags=['no_update'],
        ),
        Str('ipantfallbackprimarygroup',
            cli_name='fallback_primary_group',
            label=_('Fallback primary group'),
        ),
        Str(
            'ad_trust_agent_server*',
            label=_('IPA AD trust agents'),
            doc=_('IPA servers configured as AD trust agents'),
            flags={'virtual_attribute', 'no_create', 'no_update'}
        ),
        Str(
            'ad_trust_controller_server*',
            label=_('IPA AD trust controllers'),
            doc=_('IPA servers configured as AD trust controllers'),
            flags={'virtual_attribute', 'no_create', 'no_update'}
        ),
    )

    def get_dn(self, *keys, **kwargs):
        trust_type = kwargs.get('trust_type')
        if trust_type is None:
            raise errors.RequirementError(name='trust_type')
        try:
            return _trustconfig_dn[kwargs['trust_type']]
        except KeyError:
            raise errors.ValidationError(
                name='trust_type',
                error=_("unsupported trust type")
            )

    def _normalize_groupdn(self, entry_attrs):
        """
        Checks that group with given name/DN exists and updates the entry_attrs
        """
        if 'ipantfallbackprimarygroup' not in entry_attrs:
            return

        group = entry_attrs['ipantfallbackprimarygroup']
        if isinstance(group, (list, tuple)):
            group = group[0]

        if group is None:
            return

        try:
            dn = DN(group)
            # group is in a form of a DN
            try:
                self.backend.get_entry(dn)
            except errors.NotFound:
                raise self.api.Object['group'].handle_not_found(group)
            # DN is valid, we can just return
            return
        except ValueError:
            # The search is performed for groups with "posixgroup" objectclass
            # and not "ipausergroup" so that it can also match groups like
            # "Default SMB Group" which does not have this objectclass.
            try:
                group_entry = self.backend.find_entry_by_attr(
                    self.api.Object['group'].primary_key.name,
                    group,
                    ['posixgroup'],
                    [''],
                    DN(self.api.env.container_group, self.api.env.basedn))
            except errors.NotFound:
                raise self.api.Object['group'].handle_not_found(group)
            else:
                entry_attrs['ipantfallbackprimarygroup'] = [group_entry.dn]

    def _convert_groupdn(self, entry_attrs, options):
        """
        Convert an group dn into a name. As we use CN as user RDN, its value
        can be extracted from the DN without further LDAP queries.
        """
        if options.get('raw', False):
            return

        try:
            groupdn = entry_attrs['ipantfallbackprimarygroup'][0]
        except (IndexError, KeyError):
            groupdn = None

        if groupdn is None:
            return
        assert isinstance(groupdn, DN)

        entry_attrs['ipantfallbackprimarygroup'] = [groupdn[0][0].value]


@register()
class trustconfig_mod(LDAPUpdate):
    __doc__ = _('Modify global trust configuration.')

    takes_options = LDAPUpdate.takes_options + (_trust_type_option,)
    msg_summary = _('Modified "%(value)s" trust configuration')
    has_output = output.simple_entry

    def pre_callback(self, ldap, dn, e_attrs, attrs_list, *keys, **options):
        self.obj._normalize_groupdn(e_attrs)
        return dn

    def execute(self, *keys, **options):
        result = super(trustconfig_mod, self).execute(*keys, **options)
        result['value'] = pkey_to_value(options['trust_type'], options)
        return result

    def post_callback(self, ldap, dn, e_attrs, *keys, **options):
        self.obj._convert_groupdn(e_attrs, options)
        self.api.Object.config.show_servroles_attributes(
            e_attrs, "AD trust agent", "AD trust controller", **options)
        return dn


@register()
class trustconfig_show(LDAPRetrieve):
    __doc__ = _('Show global trust configuration.')

    takes_options = LDAPRetrieve.takes_options + (_trust_type_option,)
    has_output = output.simple_entry

    def execute(self, *keys, **options):
        result = super(trustconfig_show, self).execute(*keys, **options)
        result['value'] = pkey_to_value(options['trust_type'], options)
        return result

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        self.obj._convert_groupdn(entry_attrs, options)
        self.api.Object.config.show_servroles_attributes(
            entry_attrs, "AD trust agent", "AD trust controller", **options)

        return dn


if _nss_idmap_installed:
    _idmap_type_dict = {
        pysss_nss_idmap.ID_USER: 'user',
        pysss_nss_idmap.ID_GROUP: 'group',
        pysss_nss_idmap.ID_BOTH: 'both',
    }

    def idmap_type_string(level):
        string = _idmap_type_dict.get(int(level), 'unknown')
        return str(string)


@register()
class trust_resolve(Command):
    NO_CLI = True
    __doc__ = _('Resolve security identifiers of users and groups '
                'in trusted domains')

    takes_options = (
        Str('sids+',
            label = _('Security Identifiers (SIDs)'),
        ),
    )

    has_output_params = (
        Str('name', label=_('Name')),
        Str('sid', label=_('SID')),
    )

    has_output = (
        output.ListOfEntries('result'),
    )

    def execute(self, *keys, **options):
        result = list()
        if not _nss_idmap_installed:
            return dict(result=result)
        try:
            NAME_KEY = pysss_nss_idmap.NAME_KEY
            TYPE_KEY = pysss_nss_idmap.TYPE_KEY
            sids = [str(x) for x in options['sids']]
            xlate = pysss_nss_idmap.getnamebysid(sids)
            for sid in xlate:
                entry = dict()
                entry['sid'] = [str(sid)]
                entry['name'] = [str(xlate[sid][NAME_KEY])]
                entry['type'] = [idmap_type_string(xlate[sid][TYPE_KEY])]
                result.append(entry)
        except ValueError:
            pass

        return dict(result=result)


@register()
class adtrust_is_enabled(Command):
    NO_CLI = True

    __doc__ = _('Determine whether ipa-adtrust-install has been run on this '
                'system')

    def execute(self, *keys, **options):
        ldap = self.api.Backend.ldap2
        adtrust_dn = DN(
            ('cn', 'ADTRUST'),
            ('cn', self.api.env.host),
            ('cn', 'masters'),
            ('cn', 'ipa'),
            ('cn', 'etc'),
            self.api.env.basedn
        )

        try:
            ldap.get_entry(adtrust_dn)
        except errors.NotFound:
            return dict(result=False)

        return dict(result=True)


@register()
class compat_is_enabled(Command):
    NO_CLI = True

    __doc__ = _('Determine whether Schema Compatibility plugin is configured '
                'to serve trusted domain users and groups')

    def execute(self, *keys, **options):
        ldap = self.api.Backend.ldap2
        users_dn = DN(
            ('cn', 'users'),
            ('cn', 'Schema Compatibility'),
            ('cn', 'plugins'),
            ('cn', 'config')
        )
        groups_dn = DN(
            ('cn', 'groups'),
            ('cn', 'Schema Compatibility'),
            ('cn', 'plugins'),
            ('cn', 'config')
        )

        try:
            users_entry = ldap.get_entry(users_dn)
        except errors.NotFound:
            return dict(result=False)

        attr = users_entry.get('schema-compat-lookup-nsswitch')
        if not attr or 'user' not in attr:
            return dict(result=False)

        try:
            groups_entry = ldap.get_entry(groups_dn)
        except errors.NotFound:
            return dict(result=False)

        attr = groups_entry.get('schema-compat-lookup-nsswitch')
        if not attr or 'group' not in attr:
            return dict(result=False)

        return dict(result=True)


@register()
class sidgen_was_run(Command):
    """
    This command tries to determine whether the sidgen task was run during
    ipa-adtrust-install. It does that by simply checking the "editors" group
    for the presence of the ipaNTSecurityIdentifier attribute - if the
    attribute is present, the sidgen task was run.

    Since this command relies on the existence of the "editors" group, it will
    fail loudly in case this group does not exist.
    """
    NO_CLI = True

    __doc__ = _('Determine whether ipa-adtrust-install has been run with '
                'sidgen task')

    def execute(self, *keys, **options):
        ldap = self.api.Backend.ldap2
        editors_dn = DN(
            ('cn', 'editors'),
            ('cn', 'groups'),
            ('cn', 'accounts'),
            api.env.basedn
        )

        try:
            editors_entry = ldap.get_entry(editors_dn)
        except errors.NotFound:
            raise errors.NotFound(
                name=_('sidgen_was_run'),
                reason=_(
                    'This command relies on the existence of the "editors" '
                    'group, but this group was not found.'
                )
            )

        attr = editors_entry.get('ipaNTSecurityIdentifier')
        if not attr:
            return dict(result=False)

        return dict(result=True)


@register()
class trustdomain(LDAPObject):
    """
    Object representing a domain of the AD trust.
    """
    parent_object = 'trust'
    trust_type_idx = {'2': 'ad'}
    object_name = _('trust domain')
    object_name_plural = _('trust domains')
    object_class = ['ipaNTTrustedDomain']
    default_attributes = ['cn', 'ipantflatname', 'ipanttrusteddomainsid',
                          'ipanttrustpartner', 'ipantadditionalsuffixes']
    search_display_attributes = ['cn', 'ipantflatname',
                                 'ipanttrusteddomainsid',
                                 'ipantadditionalsuffixes']

    label = _('Trusted domains')
    label_singular = _('Trusted domain')

    takes_params = (
        Str('cn',
            label=_('Domain name'),
            cli_name='domain',
            primary_key=True),
        Str('ipantflatname?',
            cli_name='flat_name',
            label=_('Domain NetBIOS name')),
        Str('ipanttrusteddomainsid?',
            cli_name='sid',
            label=_('Domain Security Identifier')),
        Flag('domain_enabled',
             label=_('Domain enabled'),
             flags={'virtual_attribute',
                    'no_create', 'no_update', 'no_search'}),
    )

    # LDAPObject.get_dn() only passes all but last element of keys and no
    # kwargs to the parent object's get_dn() no matter what you pass to it.
    # Make own get_dn() as we really need all elements to construct proper dn.
    def get_dn(self, *keys, **kwargs):
        sdn = [('cn', x) for x in keys]
        sdn.reverse()
        trust_type = kwargs.get('trust_type')
        if not trust_type:
            trust_type = 'ad'

        dn = make_trust_dn(self.env, trust_type, DN(*sdn))
        return dn


@register()
class trustdomain_find(LDAPSearch):
    __doc__ = _('Search domains of the trust')

    def pre_callback(self, ldap, filters, attrs_list, base_dn,
                     scope, *args, **options):
        return (filters, base_dn, ldap.SCOPE_SUBTREE)

    def post_callback(self, ldap, entries, truncated, *args, **options):
        if options.get('pkey_only', False):
            return truncated
        trust_dn = self.obj.get_dn(args[0], trust_type='ad')
        trust_entry = ldap.get_entry(trust_dn)
        blocklist = trust_entry.get('ipantsidblacklistincoming') or ()
        for entry in entries:
            sid = entry.get('ipanttrusteddomainsid', [None])[0]
            if sid is None:
                continue

            if sid in blocklist:
                entry['domain_enabled'] = [False]
            else:
                entry['domain_enabled'] = [True]
        return truncated


@register()
class trustdomain_mod(LDAPUpdate):
    __doc__ = _('Modify trustdomain of the trust')

    NO_CLI = True
    takes_options = LDAPUpdate.takes_options + (_trust_type_option,)


@register()
class trustdomain_add(LDAPCreate):
    __doc__ = _('Allow access from the trusted domain')
    NO_CLI = True

    takes_options = LDAPCreate.takes_options + (_trust_type_option,)

    def pre_callback(self, ldap, dn, e_attrs, attrs_list, *keys, **options):
        # ipaNTTrustPartner must always be set to the name of the trusted
        # domain. See MS-ADTS 6.1.6.7.13
        e_attrs['ipanttrustpartner'] = [dn[0]['cn']]
        return dn


@register()
class trustdomain_del(LDAPDelete):
    __doc__ = _('Remove information about the domain associated '
                'with the trust.')

    msg_summary = _('Removed information about the trusted domain '
                    '"%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.api.Backend.ldap2
        verify_samba_component_presence(ldap, self.api)

        # Note that pre-/post- callback handling for LDAPDelete is causing
        # pre_callback to always receive empty keys. We need to catch the case
        # when root domain is being deleted

        for domain in keys[1]:
            try:
                self.obj.get_dn_if_exists(keys[0], domain, trust_type='ad')
            except errors.NotFound:
                if keys[0].lower() == domain:
                    raise errors.ValidationError(
                        name='domain',
                        error=_("cannot delete root domain of the trust, "
                                "use trust-del to delete the trust itself"))
                raise self.obj.handle_not_found(keys[0], domain)

            try:
                self.api.Command.trustdomain_enable(keys[0], domain)
            except errors.AlreadyActive:
                pass

        result = super(trustdomain_del, self).execute(*keys, **options)
        result['value'] = pkey_to_value(keys[1], options)
        return result


def fetch_domains_from_trust(myapi, trustinstance, **options):
    """
    Contact trust forest root DC and fetch trusted forest topology information.

    :param myapi: API instance
    :param trustinstance: Initialized instance of `dcerpc.TrustDomainJoins`
        class
    :param options: options passed from API command's `execute()` method

    :returns: dict containing forest domain information and forest-wide UPN
        suffixes (if any)
    """

    forest_root_name = trustinstance.remote_domain.info['dns_forest']

    # We want to use Kerberos if we have admin credentials even with SMB calls
    # as eventually use of NTLMSSP will be deprecated for trusted domain
    # operations If admin credentials are missing, 'creds' will be None and
    # fetch_domains will use HTTP/ipa.master@IPA.REALM principal, e.g. Kerberos
    # authentication as well.
    creds = generate_creds(trustinstance, style=CRED_STYLE_KERBEROS, **options)
    server = options.get('realm_server', None)
    domains = ipaserver.dcerpc.fetch_domains(
        myapi, trustinstance.local_flatname, forest_root_name, creds=creds,
        server=server)

    return domains


def add_new_domains_from_trust(myapi, trustinstance, trust_entry,
                               domains, **options):
    result = []
    if not domains:
        return result

    trust_name = trust_entry['cn'][0]
    # trust range must exist by the time add_new_domains_from_trust is called
    range_name = trust_name.upper() + '_id_range'
    old_range = myapi.Command.idrange_show(range_name, raw=True)['result']
    idrange_type = old_range['iparangetype'][0]

    suffixes = list()
    suffixes.extend(y['cn']
                    for x, y in domains['suffixes'].items()
                    if x not in domains['domains'])

    try:
        dn = myapi.Object.trust.get_dn(trust_name, trust_type='ad')
        ldap = myapi.Backend.ldap2
        entry = ldap.get_entry(dn)
        tlns = entry.get('ipantadditionalsuffixes', [])
        tlns.extend(x for x in suffixes if x not in tlns)
        entry['ipantadditionalsuffixes'] = tlns
        ftidata = domains.get('ftinfo_data', None)
        if ftidata is not None:
            entry['ipanttrustforesttrustinfo'] = [ftidata]
        ldap.update_entry(entry)
    except errors.EmptyModlist:
        pass

    is_nontransitive = int(trust_entry.get('ipanttrustattributes',
                           [0])[0]) & LSA_TRUST_ATTRIBUTE_NON_TRANSITIVE

    if is_nontransitive:
        return result

    for dom in domains['domains'].values():
        dom['trust_type'] = 'ad'
        try:
            name = dom['cn']
            del dom['cn']
            if 'all' in options:
                dom['all'] = options['all']
            if 'raw' in options:
                dom['raw'] = options['raw']

            try:
                res = myapi.Command.trustdomain_add(trust_name, name, **dom)
                result.append(res['result'])
            except errors.DuplicateEntry:
                # Ignore updating duplicate entries
                pass

            if idrange_type != 'ipa-ad-trust-posix':
                range_name = name.upper() + '_id_range'
                dom['range_type'] = 'ipa-ad-trust'
                add_range(myapi, trustinstance,
                          range_name, dom['ipanttrusteddomainsid'],
                          name, **dom)
        except errors.DuplicateEntry:
            # Ignore updating duplicate entries
            pass

    return result


@register()
class trust_fetch_domains(LDAPRetrieve):
    __doc__ = _('Refresh list of the domains associated with the trust')

    has_output = output.standard_list_of_entries
    takes_options = LDAPRetrieve.takes_options + (
        Str('realm_admin?',
            cli_name='admin',
            label=_("Active Directory domain administrator"),
            ),
        Password('realm_passwd?',
                 cli_name='password',
                 label=_("Active Directory domain administrator's password"),
                 confirm=False,
                 ),
        Str('realm_server?',
            cli_name='server',
            label=_('Domain controller for the Active Directory domain '
                    '(optional)'),
            ),
    )

    def execute(self, *keys, **options):
        ldap = self.api.Backend.ldap2
        verify_samba_component_presence(ldap, self.api)

        # Check first that the trust actually exists
        result = self.api.Command.trust_show(keys[0], all=True, raw=True)
        self.obj.warning_if_ad_trust_dom_have_missing_SID(result, **options)

        # Fetching domains kinits to a (possibly caller-supplied) AD DC,
        # possibly with caller-supplied credentials, and writes whatever
        # trust topology it returns into the directory as authoritative
        # data via a root-owned oddjobd helper. That helper connects to
        # LDAP as its own service principal, so the calling user's LDAP
        # bind never enforces any ACI on the trust entry the way
        # trust-add/-mod/-del do. Because the privileged helper bypasses
        # the caller's access entirely, the caller's effective rights are
        # not a sufficient gate here: we must verify possession of the
        # Replication Administrators privilege up front, before invoking
        # the helper -- exactly as trust-add and trust-enable-agent do.
        privilege = 'Replication Administrators'
        op_account = getattr(context, 'principal', None)
        if not principal_has_privilege(self.api, op_account, privilege):
            raise errors.ACIError(
                info=_("not allowed to refresh trust topology"))

        result = dict()
        result['result'] = []
        result['count'] = 0
        result['truncated'] = False

        # For one-way trust and external trust fetch over DBus.
        # We don't get the list in this case.
        # With privilege separation we also cannot authenticate as
        # HTTP/ principal because we have no access to its key material.
        # Thus, we'll use DBus call out to oddjobd helper in all cases
        fetch_trusted_domains_over_dbus(self.api, *keys, **options)
        result['summary'] = str(_('List of trust domains successfully '
                                      'refreshed. Use trustdomain-find '
                                      'command to list them.'))
        return result


@register()
class trust_enable_agent(Command):
    __doc__ = _("Configure this server as a trust agent.")

    NO_CLI = True

    has_output = output.standard_value
    takes_args = (
        Str(
            'remote_cn',
            cli_name='remote_name',
            label=_('Remote server name'),
            doc=_('Remote IPA server hostname'),
        ),
    )

    takes_options = (
        Flag('enable_compat',
             doc=_('Enable support for trusted domains for old clients'),
             default=False),
    )

    def execute(self, *keys, **options):
        # the server must be the local host
        # This check is needed because the forward method may failover
        # to a master different from the one specified
        if keys[0] != api.env.host:
            raise errors.ValidationError(
                name='cn', error=_("must be \"%s\"") % api.env.host)

        # the user must have the Replication Administrators privilege
        privilege = 'Replication Administrators'
        op_account = getattr(context, 'principal', None)
        if not principal_has_privilege(self.api, op_account, privilege):
            raise errors.ACIError(
                info=_("not allowed to remotely add agent"))

        # Trust must be configured

        if options['enable_compat']:
            method_arguments = "--enable-compat"
        else:
            method_arguments = ""

        dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)

        bus = dbus.SystemBus()
        obj = bus.get_object('org.freeipa.server', '/',
                             follow_name_owner_changes=True)
        server = dbus.Interface(obj, 'org.freeipa.server')

        ret, stdout, stderr = server.trust_enable_agent(method_arguments)

        result = dict(
            result=(ret == 0),
            value=keys[0],
        )

        for line in stdout.splitlines() + stderr.splitlines():
            messages.add_message(options['version'],
                                 result,
                                 messages.ExternalCommandOutput(line=line))

        return result


@register()
class trustdomain_enable(LDAPQuery):
    __doc__ = _('Allow use of IPA resources by the domain of the trust')

    has_output = output.standard_value
    msg_summary = _('Enabled trust domain "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.api.Backend.ldap2
        verify_samba_component_presence(ldap, self.api)

        if keys[0].lower() == keys[1].lower():
            raise errors.ValidationError(
                name='domain',
                error=_("Root domain of the trust is always enabled "
                        "for the existing trust")
            )
        try:
            trust_dn = self.obj.get_dn(keys[0], trust_type='ad')
            trust_entry = ldap.get_entry(trust_dn)
        except errors.NotFound:
            raise self.api.Object[self.obj.parent_object].handle_not_found(
                keys[0])

        dn = self.obj.get_dn(keys[0], keys[1], trust_type='ad')
        try:
            entry = ldap.get_entry(dn)
            sid = entry.single_value.get('ipanttrusteddomainsid', None)
            if sid in trust_entry['ipantsidblacklistincoming']:
                trust_entry['ipantsidblacklistincoming'].remove(sid)
                ldap.update_entry(trust_entry)
            else:
                raise errors.AlreadyActive()
        except errors.NotFound:
            raise self.obj.handle_not_found(*keys)

        return dict(
            result=True,
            value=pkey_to_value(keys[1], options),
        )


@register()
class trustdomain_disable(LDAPQuery):
    __doc__ = _('Disable use of IPA resources by the domain of the trust')

    has_output = output.standard_value
    msg_summary = _('Disabled trust domain "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.api.Backend.ldap2
        verify_samba_component_presence(ldap, self.api)

        if keys[0].lower() == keys[1].lower():
            raise errors.ValidationError(
                name='domain',
                error=_("cannot disable root domain of the trust, "
                        "use trust-del to delete the trust itself")
            )
        try:
            trust_dn = self.obj.get_dn(keys[0], trust_type='ad')
            trust_entry = ldap.get_entry(trust_dn)
        except errors.NotFound:
            raise self.api.Object[self.obj.parent_object].handle_not_found(
                keys[0])

        dn = self.obj.get_dn(keys[0], keys[1], trust_type='ad')
        try:
            entry = ldap.get_entry(dn)
            sid = entry.single_value.get('ipanttrusteddomainsid', None)
            if sid not in trust_entry['ipantsidblacklistincoming']:
                trust_entry['ipantsidblacklistincoming'].append(sid)
                ldap.update_entry(trust_entry)
            else:
                raise errors.AlreadyInactive()
        except errors.NotFound:
            raise self.obj.handle_not_found(*keys)

        return dict(
            result=True,
            value=pkey_to_value(keys[1], options),
        )
