import logging

from ipalib import _, errors
from ipapython import ipautil
from ipapython.dn import DN

try:
    import pysss_nss_idmap
except ImportError:
    pysss_nss_idmap = None

logger = logging.getLogger(__name__)

if pysss_nss_idmap is not None:
    pysss_type_key_translation_dict = {
        pysss_nss_idmap.ID_USER: 'user',
        pysss_nss_idmap.ID_GROUP: 'group',
        pysss_nss_idmap.ID_BOTH: 'both',
    }
else:
    pysss_type_key_translation_dict = {}

# Both constants can be used as masks against trust direction
# because bi-directional has two lower bits set.
TRUST_ONEWAY = 1
TRUST_BIDIRECTIONAL = 3

# Trust join behavior
# External trust -- allow creating trust to a non-root domain in the forest
TRUST_JOIN_EXTERNAL = 1

IPATRUST_TYPE_AD = 1
IPATRUST_TYPE_IPA = 2

# We don't want to import any of Samba Python code here just for constants
# Since these constants set in MS-ADTS, we can rely on their stability
LSA_TRUST_ATTRIBUTE_NON_TRANSITIVE = 0x00000001

_trust_direction_dict = {
        1: _('Trusting forest'),
        2: _('Trusted forest'),
        3: _('Two-way trust')
}

_trust_status_dict = {
        True: _('Established and verified'),
        False: _('Waiting for confirmation by remote side')
}

_trust_type_dict_unknown = _('Unknown')

# Trust type is a combination of ipanttrusttype and ipanttrustattributes
# We shift trust attributes by 3 bits to left so bit 0 becomes bit 3 and
# 2+(1 << 3) becomes 10.
_trust_type_dict = {
        1: _('Non-Active Directory domain'),
        2: _('Active Directory domain'),
        3: _('RFC4120-compliant Kerberos realm'),
        10: _('Non-transitive external trust to a domain in '
              'another Active Directory forest'),
        11: _('Non-transitive external trust to an RFC4120-'
              'compliant Kerberos realm')
}


def trust_type_string(level, attrs):
    """
    Returns a string representing a type of the trust.
    The original field is an enum:
      LSA_TRUST_TYPE_DOWNLEVEL  = 0x00000001,
      LSA_TRUST_TYPE_UPLEVEL    = 0x00000002,
      LSA_TRUST_TYPE_MIT        = 0x00000003
    """
    transitive = int(attrs) & LSA_TRUST_ATTRIBUTE_NON_TRANSITIVE
    string = _trust_type_dict.get(int(level) | (transitive << 3),
                                  _trust_type_dict_unknown)
    return str(string)


def trust_direction_string(level):
    """
    Returns a string representing a direction of the trust.
    The original field is a bitmask taking two bits in use
      LSA_TRUST_DIRECTION_INBOUND  = 0x00000001,
      LSA_TRUST_DIRECTION_OUTBOUND = 0x00000002
    """
    string = _trust_direction_dict.get(int(level), _trust_type_dict_unknown)
    return str(string)


def trust_status_string(level):
    string = _trust_status_dict.get(level, _trust_type_dict_unknown)
    return str(string)


def ipatrust_encode_type(trust_type, direction=TRUST_ONEWAY):
    """
    Returns an integer representing IPA trust type
    ipaPartnerTrustType attribute will encode:
       bits 0..1 -- direction of trust
          bit 0  -- one-way incoming trust
          bit 1  -- one-way outgoing trust
       bits 4..7 -- type of trust
          bit 4  -- trust to Active Directory
          bit 5  -- trust to IPA
    """
    trust = 0
    if trust_type == 'ad':
        trust = IPATRUST_TYPE_AD
    elif trust_type == 'ipa':
        trust = IPATRUST_TYPE_IPA

    return (trust << 4) | direction


def parse_sid(sid):
    """Parse a Windows/IPA SID string into ``(revision, authority, sub_auths)``.

    Raises ``ValueError`` if *sid* is not a valid revision-1 SID string.
    """
    if not isinstance(sid, str) or not sid.startswith('S-'):
        raise ValueError(f"Invalid SID: {sid!r}")

    parts = sid[2:].split('-')
    if len(parts) < 3 or len(parts) > 17:
        raise ValueError(f"Invalid SID: {sid!r}")

    for part in parts:
        if not part.isascii() or not part.isdigit():
            raise ValueError(f"Invalid SID: {sid!r}")

    revision = int(parts[0])
    authority = int(parts[1])
    sub_auths = tuple(int(p) for p in parts[2:])

    if revision != 1:
        raise ValueError(f"Unsupported SID revision {revision}: {sid!r}")
    if authority < 0 or authority >= (1 << 48):
        raise ValueError(f"Invalid SID authority {authority}: {sid!r}")
    if any(sa < 0 or sa >= (1 << 32) for sa in sub_auths):
        raise ValueError(f"Invalid SID sub-authority in {sid!r}")

    return (revision, authority, sub_auths)


def is_sid_valid(sid):
    """Return True if *sid* is a valid SID string."""
    try:
        parse_sid(sid)
    except ValueError:
        return False
    return True


class TrustDomainValidator:
    """Samba-free validator for trusted domain objects via LDAP and SSSD."""

    ATTR_FLATNAME = 'ipantflatname'
    ATTR_SID = 'ipantsecurityidentifier'
    ATTR_TRUSTED_SID = 'ipanttrusteddomainsid'
    ATTR_TRUST_PARTNER = 'ipanttrustpartner'
    ATTR_TRUST_AUTHOUT = 'ipanttrustauthoutgoing'

    def __init__(self, api):
        self.api = api
        self.ldap = self.api.Backend.ldap2
        self.domain = None
        self.flatname = None
        self.dn = None
        self.sid = None
        self._domains = None

    def is_configured(self):
        cn_trust_local = DN(('cn', self.api.env.domain),
                            self.api.env.container_cifsdomains,
                            self.api.env.basedn)
        try:
            entry_attrs = self.ldap.get_entry(cn_trust_local,
                                              [self.ATTR_FLATNAME,
                                               self.ATTR_SID])
            self.flatname = entry_attrs[self.ATTR_FLATNAME][0]
            self.sid = entry_attrs[self.ATTR_SID][0]
            self.dn = entry_attrs.dn
            self.domain = self.api.env.domain
        except errors.NotFound:
            return False
        return True

    def get_trusted_domains(self):
        """Return case-insensitive dict of ``(flatname, sid_str)`` by domain."""
        cn_trust = DN(('cn', 'ad'), self.api.env.container_trusts,
                      self.api.env.basedn)

        result = ipautil.CIDict()
        try:
            search_kw = {'objectClass': 'ipaNTTrustedDomain'}
            flt = self.ldap.make_filter(search_kw, rules=self.ldap.MATCH_ALL)
            entries, _truncated = self.ldap.find_entries(
                filter=flt,
                base_dn=cn_trust,
                attrs_list=[self.ATTR_TRUSTED_SID,
                            self.ATTR_FLATNAME,
                            self.ATTR_TRUST_PARTNER]
            )
        except errors.NotFound:
            return result

        for e in entries:
            try:
                t_partner = e.single_value[self.ATTR_TRUST_PARTNER]
                fname_norm = e.single_value[self.ATTR_FLATNAME].lower()
                trusted_sid = e.single_value[self.ATTR_TRUSTED_SID]
                parse_sid(trusted_sid)
            except (KeyError, ValueError) as exc:
                logger.warning("Trusted domain '%s' entry misses or has "
                               "invalid attribute: %s", e.dn, exc)
                continue

            result[t_partner] = (fname_norm, trusted_sid)
        return result

    def set_trusted_domains(self):
        if not self._domains:
            self._domains = self.get_trusted_domains()
        if len(self._domains) == 0:
            raise errors.ValidationError(name='sid',
                                         error=_('no trusted domain '
                                                 'is configured'))

    def get_domain_by_sid(self, sid, exact_match=False):
        if not self.domain:
            raise errors.ValidationError(name='sid',
                                         error=_('domain is not configured'))

        try:
            test_rev, test_auth, test_subauths = parse_sid(sid)
        except ValueError:
            raise errors.ValidationError(name='sid',
                                         error=_('SID is not valid'))

        self.set_trusted_domains()

        if exact_match:
            for domain in self._domains:
                if sid == self._domains[domain][1]:
                    return domain

            raise errors.NotFound(reason=_("SID does not match exactly"
                                           "with any trusted domain's SID"))

        for domain in self._domains:
            dom_rev, dom_auth, dom_subauths = parse_sid(
                self._domains[domain][1])
            if (test_rev, test_auth) != (dom_rev, dom_auth):
                continue
            num_auths = min(len(test_subauths), len(dom_subauths))
            if test_subauths[:num_auths] == dom_subauths[:num_auths]:
                return domain

        raise errors.NotFound(reason=_('SID does not match any '
                                       'trusted domain'))

    def is_trusted_sid_valid(self, sid):
        try:
            self.get_domain_by_sid(sid)
        except (errors.ValidationError, errors.NotFound):
            return False
        else:
            return True

    def is_trusted_domain_sid_valid(self, sid):
        try:
            self.get_domain_by_sid(sid, exact_match=True)
        except (errors.ValidationError, errors.NotFound):
            return False
        else:
            return True

    def get_trusted_domain_object_sid(self, object_name,
                                      fallback_to_ldap=True):
        if pysss_nss_idmap is None:
            raise errors.ValidationError(
                name=_('trusted domain object'),
                error=_('SSSD Python bindings are not available'))

        result = pysss_nss_idmap.getsidbyname(object_name)
        if object_name in result and \
           (pysss_nss_idmap.SID_KEY in result[object_name]):
            object_sid = result[object_name][pysss_nss_idmap.SID_KEY]
            if self.is_trusted_sid_valid(object_sid):
                return object_sid
            raise errors.ValidationError(name=_('trusted domain object'),
                                         error=_('Object does not belong '
                                                 'to a trusted domain'))

        raise errors.ValidationError(name=_('trusted domain object'),
                                     error=_('SSSD was unable to resolve '
                                             'the object to a valid SID'))

    def get_trusted_domain_object_type(self, name_or_sid):
        if pysss_nss_idmap is None:
            return None

        object_type = None
        if is_sid_valid(name_or_sid):
            result = pysss_nss_idmap.getnamebysid(name_or_sid)
        else:
            result = pysss_nss_idmap.getsidbyname(name_or_sid)

        if name_or_sid in result:
            object_type = result[name_or_sid].get(pysss_nss_idmap.TYPE_KEY)

        return pysss_type_key_translation_dict.get(object_type)

    def get_trusted_domain_object_from_sid(self, sid):
        logger.debug("Converting SID to object name: %s", sid)

        if not self.is_trusted_sid_valid(sid):
            raise errors.ValidationError(name='sid', error='SID is not valid')

        if pysss_nss_idmap is None:
            raise errors.NotFound(
                reason=_("Anchor '%(anchor)s' could not be resolved.")
                % dict(anchor=sid))

        result = pysss_nss_idmap.getnamebysid(sid).get(sid)
        valid_types = (pysss_nss_idmap.ID_USER,
                       pysss_nss_idmap.ID_GROUP,
                       pysss_nss_idmap.ID_BOTH)

        if result and result.get(pysss_nss_idmap.TYPE_KEY) in valid_types:
            return result.get(pysss_nss_idmap.NAME_KEY)

        raise errors.NotFound(
            reason=_("Anchor '%(anchor)s' could not be resolved.")
            % dict(anchor=sid))

    def get_sid_from_domain_name(self, name):
        """Return SID string for a trusted domain by DNS or flat name."""
        if not name:
            return None
        needle = name.lower()
        for info in self.get_trusted_domains().values():
            dns_dom = (info.get('dns_domain') or '').lower()
            flat = (info.get('flatname') or '').lower()
            if needle in (dns_dom, flat):
                return info.get('sid')
        return None
