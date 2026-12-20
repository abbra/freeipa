#
# Copyright (C) 2026  Red Hat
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
#
"""Native (Samba-free) implementation of the local half of an
IPA-to-IPA trust.

An IPA-to-IPA trust is a pair of trusted domain objects (TDOs), one
in each deployment, sharing a single symmetric secret, and a set of
cross-realm Kerberos principals in each deployment's Kerberos
database. The layout mirrors what Samba does for an AD trust (see
ipasam_set_trusted_domain() and handle_cross_realm_princs() in
daemons/ipa-sam/ipa_sam.c) with the following differences:

* the TDO lives in the same cn=ad container under cn=trusts as the
  TDOs of AD trusts, which is where SSSD looks for it, and has no SID
  attributes;
* the same secret is used for the incoming and the outgoing
  direction;
* the principals' keys are set locally through the 389-ds keytab
  extended operation (GetKeytabControl, see asn1/ipa_asn1.c), the
  same mechanism ipasam uses via ipaasn1_enc_getkt().
"""

from __future__ import absolute_import

import logging
import re
import struct
import time
import tempfile
import ldap

from ipaplatform.paths import paths
from ipapython import ipaldap
from ipapython.ipautil import realm_to_suffix

from ipalib import _, errors
from ipalib.constants import ALLOWED_NETBIOS_CHARS, DOMAIN_LEVEL_2
from ipapython.dn import DN

logger = logging.getLogger()

# OID of the keytab extended operation, shared with the keytab plugin
# and ipasam (see util/ipa_krb5.h)
KEYTAB_GET_OID = '2.16.840.1.113730.3.8.10.5'

# Kerberos enctype numbers (krb5.h) as passed in GetKeytabControl
ENCTYPE_AES256_CTS_HMAC_SHA1_96 = 17
ENCTYPE_AES128_CTS_HMAC_SHA1_96 = 18
ENCTYPE_ARCFOUR_HMAC = 3

# ipaNTSupportedEncryptionTypes bit values (LSA_KERBEROS_ENCTYPE,
# see samba/librpc/idl/lsa.idl)
LSA_KERB_ENCTYPE_RC4_HMAC_MD5 = 0x04
LSA_KERB_ENCTYPE_AES128_CTS_HMAC_SHA1_96 = 0x08
LSA_KERB_ENCTYPE_AES256_CTS_HMAC_SHA1_96 = 0x10

# LSA trust record values (see samba/librpc/idl/lsa.idl)
LSA_TRUST_TYPE_UPLEVEL = 1
LSA_TRUST_DIRECTION_INBOUND = 1
LSA_TRUST_DIRECTION_OUTBOUND = 2
LSA_TRUST_ATTRIBUTE_FOREST_TRANSITIVE = 0x00000008
LSA_TRUST_ATTRIBUTE_NON_TRANSITIVE = 0x80

# LSA_TRUST_AUTH_TYPE_CLEAR (see samba/librpc/idl/drsblobs.idl)
LSA_TRUST_AUTH_TYPE_CLEAR = 2

# krbTicketFlags: disallow all tickets, the same value ipasam sets on
# the trust agent principal (IPASAM_DISALLOW_ALL_TIX)
KRB_DISALLOW_ALL_TIX = 0x40

# Magic uidNumber value for TDOs (IPA_MAGIC_ID_STR in ipa_sam.c)
IPA_MAGIC_ID = '-1'

# Groups granted read access to the trust secrets, the same set the
# AD trust install grants (see ipaserver/install/plugins/adtrust.py)
LDAP_CN_ADTRUST_AGENTS = 'cn=adtrust agents,cn=sysaccounts,cn=etc'
LDAP_CN_TRUST_ADMINS = 'cn=trust admins,cn=groups,cn=accounts'


def fips_enabled():
    """Mirror of the FIPS mode check performed by ipasam."""
    try:
        with open('/proc/sys/crypto/fips_enabled') as f:
            return f.read().strip() == '1'
    except (IOError, OSError):
        return False


def default_enctypes():
    """Kerberos enctypes used for the trust principals, with RC4
    dropped in FIPS mode, mirroring ipasam's default_enctypes list."""
    enctypes = [ENCTYPE_AES256_CTS_HMAC_SHA1_96,
                ENCTYPE_AES128_CTS_HMAC_SHA1_96]
    if not fips_enabled():
        enctypes.append(ENCTYPE_ARCFOUR_HMAC)
    return enctypes


def lsa_enctypes_mask():
    """ipaNTSupportedEncryptionTypes value, mirroring ipasam's
    supported_enctypes default."""
    if fips_enabled():
        return (LSA_KERB_ENCTYPE_AES128_CTS_HMAC_SHA1_96
                | LSA_KERB_ENCTYPE_AES256_CTS_HMAC_SHA1_96)
    return (LSA_KERB_ENCTYPE_RC4_HMAC_MD5
            | LSA_KERB_ENCTYPE_AES128_CTS_HMAC_SHA1_96
            | LSA_KERB_ENCTYPE_AES256_CTS_HMAC_SHA1_96)


def make_netbios_name(s):
    """Same heuristic as ipaserver/install/adtrustinstance.py."""
    return ''.join([c for c in s.split('.')[0].upper()
                    if c in ALLOWED_NETBIOS_CHARS])[:15]


# ---------------------------------------------------------------------------
# GetKeytabControl BER encoding
#
# The ASN.1 definitions live in asn1/ipa.asn1 and are processed by
# asn1c at build time:
#
#   GetKeytabControl ::= CHOICE {
#       newkeys [0] GKNewKeys,
#       curkeys [1] GKCurrentKeys,
#       reply   [2] GKReply
#   }
#   GKNewKeys ::= SEQUENCE {
#       serviceIdentity [0] OCTET STRING,
#       enctypes        [1] SEQUENCE OF Int32,
#       password        [2] OCTET STRING OPTIONAL
#   }
# ---------------------------------------------------------------------------

def _ber_len(length):
    if length < 0x80:
        return struct.pack('B', length)
    data = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return struct.pack('B', 0x80 | len(data)) + data


def _ber(tag, value):
    return struct.pack('B', tag) + _ber_len(len(value)) + value


def _ber_int32(value):
    """Encode a non-negative int32 value as a minimal DER INTEGER,
    the same asn1c does for the Int32 type."""
    if value < 0:
        raise ValueError('only non-negative values are supported')
    nbytes = (value.bit_length() + 8) // 8
    data = value.to_bytes(nbytes, 'big')
    if data[0] & 0x80:
        # Keep the value non-negative in two's complement form
        data = b'\x00' + data
    return _ber(0x02, data)


def encode_getkt_newkeys(principal, enctypes, password=None):
    """Encode the newkeys branch of GetKeytabControl, byte-identical
    to the ipaasn1_enc_getkt() C encoder in asn1/ipa_asn1.c.
    The SEQUENCE fields carry their ASN.1 explicit context tags:

        a0 <len>                            # newkeys [0]
          30 <len>
            a0 <len> 04 <len> <principal>  # serviceIdentity [0]
            a1 <len> 30 <len> <Int32>*     # enctypes [1]
            a2 <len> 04 <len> <password>   # password [2], optional
    """
    seq = _ber(0xa0, _ber(0x04, principal.encode('utf-8')))
    seq += _ber(0xa1, _ber(0x30, b''.join(
        _ber_int32(e) for e in enctypes)))
    if password is not None:
        seq += _ber(0xa2, _ber(0x04, password.encode('utf-8')))
    return _ber(0xa0, _ber(0x30, seq))


def encode_trust_auth_blob(secret):
    """NDR-encode the trustAuthInOutBlob structure (see samba
    librpc/idl/drsblobs.idl) with a single CLEAR password entry.

    This is the layout ipasam stores into the
    ipaNTTrustAuthIncoming/ipaNTTrustAuthOutgoing attributes of the
    TDO, the same layout the trust agents expect to read:

        trustAuthInOutBlob ::= struct {
            uint32 count;                    # 1
            uint32 current_offset;           # 12
            uint32 previous_offset;          # total size, previous is empty
            AuthenticationInformationArray current;
        }
        AuthenticationInformation ::= struct {
            NTTIME LastUpdateTime;           # 8 bytes
            uint32 AuthType;                 # TRUST_AUTH_TYPE_CLEAR
            uint32 size;                     # CLEAR password size
            uint8 password[size];            # UTF-16LE, padded to 4
        }
    """
    password = secret.encode('utf-16-le')
    # Convert the UNIX time to the NT time format, the same
    # samba.unix2nttime() does
    nttime = (int(time.time()) + 11644473600) * 10000000
    # AuthenticationInformation incl. the NDR_ALIGN4 pad
    info = struct.pack('<q', nttime)    # LastUpdateTime
    info += struct.pack('<L', LSA_TRUST_AUTH_TYPE_CLEAR)  # AuthType
    info += struct.pack('<L', len(password))
    info += password
    pad = (4 - (len(info) % 4)) % 4
    info += b'\x00' * pad
    # previous_offset must match the total size of the struct in case
    # the previous array is empty (see drsblobs.idl)
    previous_offset = 12 + len(info)
    return (struct.pack('<L', 1)          # count
            + struct.pack('<L', 12)       # current_offset
            + struct.pack('<L', previous_offset)  # previous_offset
            + info)


def set_principal_key(ldap, principal, password, enctypes):
    """Set the keys of a principal through the keytab extended
    operation.

    :param ldap: ipa LDAP backend (api.Backend.ldap2)
    :param principal: full principal name (incl. the realm)
    :param password: new password for the principal
    :param enctypes: list of Kerberos enctype numbers
    """
    from ldap.extop import ExtendedRequest

    req = ExtendedRequest(KEYTAB_GET_OID,
                          encode_getkt_newkeys(principal, enctypes,
                                               password))
    try:
        # the answer has no OID of its own: success is that no error was
        # raised, as for ipasam
        _resp_oid, resp_value = ldap.conn.extop_s(req)
    except Exception as e:
        raise errors.ExecutionError(
            message=_('Failed to set keys of principal %(principal)s: '
                      '%(error)s') % dict(principal=principal,
                                          error=str(e)))
    return resp_value


def trust_principals(local_realm, local_flatname, remote_realm,
                     remote_flatname, direction, secret):
    """Compute the cross-realm principals of the trust.

    Mirrors handle_cross_realm_princs() in daemons/ipa-sam/ipa_sam.c.
    For IPA-to-IPA trusts the same shared secret is used in both
    directions.

    :param direction: LSA_TRUST_DIRECTION_INBOUND,
        LSA_TRUST_DIRECTION_OUTBOUND or the bitwise OR of the two
    :param secret: the shared trust secret
    :returns: list of dicts with keys: principal, alias, password,
        disabled, agent_permission
    """
    principals = []
    # Incoming trust: the remote deployment authenticates to us
    if direction & LSA_TRUST_DIRECTION_INBOUND:
        principals.append(dict(
            principal='krbtgt/%s@%s' % (local_realm, remote_realm),
            alias=None,
            password=secret,
            disabled=False,
            agent_permission=False,
        ))
        principals.append(dict(
            # Used by the trust agents of the remote deployment to
            # retrieve the trusted domain credentials; disabled on our
            # side, the same as for AD trusts
            principal='krbtgt/%s@%s' % (local_flatname, remote_realm),
            alias='%s$@%s' % (local_flatname, remote_realm),
            password=secret,
            disabled=True,
            agent_permission=True,
        ))
    # Outgoing trust: we authenticate to the remote deployment
    if direction & LSA_TRUST_DIRECTION_OUTBOUND:
        principals.append(dict(
            principal='krbtgt/%s@%s' % (remote_realm, local_realm),
            alias=None,
            password=secret,
            disabled=False,
            agent_permission=False,
        ))
        principals.append(dict(
            principal='krbtgt/%s@%s' % (remote_flatname, local_realm),
            alias='%s$@%s' % (remote_flatname, local_realm),
            password=secret,
            disabled=False,
            agent_permission=False,
        ))
    return principals


def _as_str_list(values):
    """Normalize a list of attribute values to str (LDAP returns
    bytes for non-text attributes)."""
    return [value.decode('utf-8') if isinstance(value, bytes)
            else value for value in values]


def _get_fallback_gid(ldap, env):
    """Resolve the gidNumber for the TDO account.

    The same way ipasam does it: the local Samba domain entry
    (objectClass ipaNTDomainAttrs, present when an AD trust has been
    installed) carries the DN of the fallback primary group. When no
    such entry exists (a pure IPA-to-IPA deployment without Samba)
    the root group is used, the TDO account has no real login.
    """
    entries, _truncated = ldap.find_entries(
        filter='(objectclass=ipaNTDomainAttrs)',
        base_dn=env.basedn,
        scope=ldap.SCOPE_SUBTREE,
        attrs_list=['ipaNTFallbackPrimaryGroup'])
    for entry in entries:
        group_dn = entry.get('ipaNTFallbackPrimaryGroup')
        if group_dn:
            group = ldap.get_entry(DN(group_dn[0]), ['gidNumber'])
            return int(group.get('gidNumber')[0])
    return 0


DOMAIN_SID_RE = re.compile(r'S-1-5-21-\d+-\d+-\d+')


def tdo_attributes(remote_domain, remote_flatname, secret, direction,
                   external, fallback_gid, sid=None):
    """Attributes of the trusted domain object, mirroring what
    ipasam_set_trusted_domain() writes (sans the SID blacklists, which do
    not apply to IPA deployments; the domain SID is there when it is
    known, and the KDC needs it to accept the PAC of the domain's
    users). The
    ipaTrustObject auxiliary object class and the ipaPartnerTrustType
    attribute are added by the trust_add command itself, the same way
    as for AD trusts.
    """
    if external:
        trust_attributes = LSA_TRUST_ATTRIBUTE_NON_TRANSITIVE
    else:
        trust_attributes = LSA_TRUST_ATTRIBUTE_FOREST_TRANSITIVE
    attrs = {
        'objectClass': ['ipaNTTrustedDomain', 'ipaIDobject',
                        'posixAccount'],
        'cn': remote_domain,
        'uid': '%s$' % remote_flatname,
        'uidNumber': IPA_MAGIC_ID,
        'gidNumber': str(fallback_gid),
        'homeDirectory': '/dev/null',
        'ipaNTFlatName': remote_flatname,
        'ipaNTTrustPartner': remote_domain,
        'ipaNTTrustType': str(LSA_TRUST_TYPE_UPLEVEL),
        'ipaNTTrustAttributes': str(trust_attributes),
        'ipaNTTrustDirection': str(direction),
        'ipaNTTrustPosixOffset': '0',
        'ipaNTSupportedEncryptionTypes': str(lsa_enctypes_mask()),
        'ipaNTTrustAuthIncoming': encode_trust_auth_blob(secret),
        'ipaNTTrustAuthOutgoing': encode_trust_auth_blob(secret),
    }
    if sid is not None:
        attrs['ipaNTTrustedDomainSID'] = sid
    return attrs


def _update(ldap, entry):
    try:
        ldap.update_entry(entry)
    except errors.EmptyModlist:
        pass


def _upsert_tdo(ldap, tdo_dn, attrs):
    """Create or update the trusted domain object entry."""
    try:
        entry = ldap.get_entry(tdo_dn)
    except errors.NotFound:
        ldap.add_entry(ldap.make_entry(tdo_dn, attrs))
        return False
    old_direction = entry.get('ipanttrustdirection', [])
    if not old_direction or int(old_direction[0]) != int(
            attrs['ipaNTTrustDirection']):
        raise errors.ValidationError(
            name='trust direction',
            error=_('Delete the existing trust before changing its direction'))

    for name, value in attrs.items():
        if name == 'objectClass':
            existing = _as_str_list(entry.get('objectclass', []))
            known = {oc.lower() for oc in existing}
            entry['objectclass'] = existing + [
                oc for oc in value if oc.lower() not in known]
        else:
            entry[name] = [value]
    _update(ldap, entry)
    return True


def _upsert_principal(ldap, env, tdo_dn, princ, enctypes):
    """Create or update a cross-realm principal as a child entry of
    the TDO and set its keys through the keytab extended operation.
    Mirrors set_krb_princ() in daemons/ipa-sam/ipa_sam.c.
    """
    dn = DN(('krbPrincipalName', princ['principal']), tdo_dn)
    try:
        entry = ldap.get_entry(dn)
    except errors.NotFound:
        entry = None

    if entry is None:
        objectclasses = ['krbPrincipal', 'krbPrincipalAux',
                         'krbTicketPolicyAux']
        attrs = {
            'objectClass': objectclasses,
            'krbPrincipalName': [princ['principal']],
            'krbCanonicalName': princ['principal'],
        }
        if princ.get('alias'):
            attrs['krbPrincipalName'].append(princ['alias'])
        if princ['disabled']:
            attrs['krbTicketFlags'] = [str(KRB_DISALLOW_ALL_TIX)]
        if princ['agent_permission']:
            objectclasses.append('ipaAllowedOperations')
            attrs['ipaAllowedToPerform;read_keys'] = [
                DN(LDAP_CN_ADTRUST_AGENTS, env.basedn),
                DN(LDAP_CN_TRUST_ADMINS, env.basedn),
            ]
        ldap.add_entry(ldap.make_entry(dn, attrs))
    else:
        principal_names = _as_str_list(entry.get('krbPrincipalName', []))
        if princ.get('alias') and princ['alias'] not in principal_names:
            entry['krbPrincipalName'] = principal_names + [princ['alias']]
        if princ['disabled']:
            entry['krbTicketFlags'] = [str(KRB_DISALLOW_ALL_TIX)]
        _update(ldap, entry)

    set_principal_key(ldap, princ['principal'], princ['password'],
                      enctypes)


def probe_remote_realm(domain, server=None):
    """Probe the remote deployment's LDAP server to determine whether
    it is an IPA deployment or Active Directory.

    The remote server is taken from the given name, or discovered via
    the _ldap._tcp.<domain> SRV record (falling back to the domain's
    A/AAAA records). The determination is based on the remote
    rootDSE: Active Directory servers advertise
    isGlobalCatalogRouter, IPA 389-ds servers expose ipaDomainLevel,
    set by the topology plugin's DSE callback (see
    daemons/ipa-slapi-plugins/topology/topology_init.c).

    :returns: 'ipa', 'ad', or None if the type could not be
        determined
    """
    from ipapython.dnsutil import query_srv, resolve_ip_addresses

    host = None
    if server is not None:
        host = server
    else:
        try:
            srv = query_srv('_ldap._tcp.%s' % domain)
        except Exception:
            srv = []
        if srv:
            host = srv[0].target
            if host.endswith('.'):
                host = host[:-1]
        if host is None:
            try:
                addrs = resolve_ip_addresses(domain)
            except Exception:
                addrs = []
            if addrs:
                host = addrs[0]

    if host is None:
        return None

    conn = None
    entries = []
    try:
        conn = ldap.initialize('ldaps://%s:636' % host)
        conn.simple_bind_s('', '')
        entries = conn.search_s('', ldap.SCOPE_BASE, '(objectClass=*)',
                                ['isGlobalCatalogRouter', 'ipaDomainLevel'])
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.unbind_s()
            except Exception:
                pass

    if not entries:
        return None
    _dn, attrs = entries[0]
    if attrs.get('ipaDomainLevel'):
        return 'ipa'
    if attrs.get('isGlobalCatalogRouter'):
        return 'ad'
    return None


def verify_remote_ipa_level(domain, server, ca_chain):
    """Verify the peer's identity and domain level over authenticated LDAPS."""
    if not server:
        raise errors.ValidationError(
            name='realm_server', error=_('A peer server is required'))
    host = server.rstrip('.').lower()
    peer_domain = domain.rstrip('.').lower()
    dns_name = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if (not re.fullmatch(r'(?:' + dns_name + r'\.)*' + dns_name, host)
            or not (host == peer_domain or host.endswith('.' + peer_domain))):
        raise errors.ValidationError(
            name='realm_server',
            error=_('The peer server must belong to the trusted domain'))
    if not ca_chain:
        raise errors.ValidationError(
            name='ca_chain', error=_('A trusted peer CA chain is required'))

    conn = None
    try:
        with tempfile.NamedTemporaryFile(
                mode='w', encoding='ascii', dir=paths.IPA_CCACHES,
                prefix='trust-ca-') as cafile:
            cafile.write(ca_chain)
            cafile.flush()
            conn = ipaldap.ldap_initialize(
                'ldaps://%s:636' % host, cacertfile=cafile.name)
            conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)
            conn.simple_bind_s('', '')
            entries = conn.search_s(
                '', ldap.SCOPE_BASE, '(objectClass=*)',
                ['ipaDomainLevel', 'namingContexts'])
    except (ldap.LDAPError, OSError, UnicodeError) as e:
        raise errors.NetworkError(
            uri='ldaps://%s:636' % host,
            error=_('Unable to verify the peer LDAP server: %s') % e) from e
    finally:
        if conn is not None:
            try:
                conn.unbind_s()
            except ldap.LDAPError:
                pass

    try:
        attrs = entries[0][1]
        levels = attrs.get('ipaDomainLevel', [])
        contexts = attrs['namingContexts']
        level = int(levels[0]) if len(levels) == 1 else 0
        suffix = realm_to_suffix(peer_domain)
        matches_domain = any(DN(value.decode('utf-8')) == suffix
                             for value in contexts)
    except (IndexError, KeyError, TypeError, ValueError, UnicodeError):
        level, matches_domain = 0, False
    if not matches_domain:
        raise errors.ValidationError(
            name='realm_server',
            error=_('The peer LDAP server does not serve the trusted domain'))
    if level < DOMAIN_LEVEL_2:
        raise errors.ValidationError(
            name='domain level',
            error=_('The peer must have IPA domain level %d or higher')
            % DOMAIN_LEVEL_2)


def establish_ipa_trust(api, remote_domain, secret, direction,
                        external=False, sid=None):
    """Establish the local half of an IPA-to-IPA trust.

    Creates or updates the trusted domain object under
    cn=ad,cn=trusts and the set of cross-realm Kerberos principals
    with the keys derived from the given shared secret.

    :param api: IPA API instance
    :param remote_domain: DNS domain name of the remote deployment
    :param secret: the shared trust secret
    :param direction: LSA_TRUST_DIRECTION_INBOUND,
        LSA_TRUST_DIRECTION_OUTBOUND or the bitwise OR of the two
    :param external: whether the trust is external (non-transitive)
    :param sid: the SID of the remote domain, when known
    :returns: dict with the TDO DN
    """
    env = api.env
    realm = env.realm
    remote_realm = remote_domain.rstrip('.').upper()
    if (remote_domain.rstrip('.').lower() == env.domain.rstrip('.').lower()
            or remote_realm == realm.upper()):
        raise errors.ValidationError(
            name='domain',
            error=_('Cannot establish a trust to the local domain or realm'))

    if not secret:
        raise errors.ValidationError(
            name='trust_secret',
            error=_('Trust secret must not be empty'))

    valid_dir_mask = LSA_TRUST_DIRECTION_INBOUND | LSA_TRUST_DIRECTION_OUTBOUND
    if not direction or (direction & ~valid_dir_mask):
        raise errors.ValidationError(
            name='direction',
            error=_('Invalid trust direction %r') % (direction,))

    local_flatname = make_netbios_name(realm)
    remote_flatname = make_netbios_name(remote_domain)
    if remote_flatname.upper() == local_flatname.upper():
        raise errors.ValidationError(
            name='domain',
            error=_('Trusted domain NetBIOS name %(flat)s collides with the '
                    'local domain NetBIOS name') % dict(flat=remote_flatname))

    container_dn = DN(env.container_adtrusts, env.basedn)
    tdo_dn = DN(('cn', remote_domain), container_dn)

    ldap = api.Backend.ldap2
    try:
        ldap.get_entry(container_dn)
    except errors.NotFound:
        raise errors.ExecutionError(
            message=_('The %s container is missing; the server needs to '
                      'be updated (ipa-server-upgrade) before IPA-to-IPA '
                      'trusts can be established') % container_dn)

    if sid is not None:
        if not DOMAIN_SID_RE.fullmatch(sid):
            raise errors.ValidationError(
                name='trusted_sid',
                error=_('Not the SID of a domain'))
        try:
            local_cifs = ldap.get_entry(
                DN(('cn', env.domain), env.container_cifsdomains, env.basedn),
                ['ipantsecurityidentifier'])
            local_sid = local_cifs.single_value.get('ipantsecurityidentifier')
            if isinstance(local_sid, bytes):
                local_sid = local_sid.decode('utf-8', errors='replace')
            if local_sid and local_sid == sid:
                raise errors.ValidationError(
                    name='trusted_sid',
                    error=_('Trusted domain SID cannot match the local '
                            'domain SID'))
        except errors.NotFound:
            pass
        sid_filter = ldap.make_filter_from_attr(
            'ipanttrusteddomainsid', sid)
        flt = ldap.combine_filters(
            ['(objectclass=ipaNTTrustedDomain)', sid_filter], '&')
        try:
            existing, _trunc = ldap.find_entries(
                filter=flt,
                attrs_list=['cn'],
                base_dn=container_dn,
                scope=ldap.SCOPE_ONELEVEL)
            for entry in existing:
                other_cn = str(entry.single_value.get('cn', ''))
                if other_cn.lower() != remote_domain.lower():
                    raise errors.ValidationError(
                        name='trusted_sid',
                        error=_('Trusted domain SID %(sid)s is already used '
                                'by trust %(name)s') % dict(
                                    sid=sid, name=other_cn))
        except errors.NotFound:
            pass

    fallback_gid = _get_fallback_gid(ldap, env)

    attrs = tdo_attributes(remote_domain, remote_flatname, secret,
                           direction, external, fallback_gid, sid)
    existed = _upsert_tdo(ldap, tdo_dn, attrs)

    enctypes = default_enctypes()
    for princ in trust_principals(realm, local_flatname, remote_realm,
                                  remote_flatname, direction, secret):
        _upsert_principal(ldap, env, tdo_dn, princ, enctypes)

    return dict(tdo_dn=tdo_dn, existed=existed)
