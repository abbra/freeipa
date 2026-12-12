#
# Copyright (C) 2026 FreeIPA Contributors, see 'COPYING' for license.
#
"""Unit tests for the entries of the native local half of an IPA-to-IPA
trust (ipaserver/ipa_trust_kdb.py) against a stand-in for the LDAP
backend that has the API of the real one: entries are made, added and
updated as objects."""
from __future__ import absolute_import

from unittest import mock

import pytest

from ipalib import errors
from ipapython.dn import DN

from ipaserver import ipa_trust_kdb as kdb

SID = 'S-1-5-21-1-2-3'


class FakeLdap:
    SCOPE_SUBTREE = 2

    def __init__(self, entries=()):
        self.entries = {str(e['dn']): e for e in entries}
        self.updated = []

    def make_entry(self, dn, attrs=None):
        entry = dict(attrs or {})
        entry['dn'] = dn
        return entry

    def add_entry(self, entry):
        assert isinstance(entry, dict), 'entries are added as objects'
        self.entries[str(entry['dn'])] = entry

    def get_entry(self, dn, attrs_list=None):
        try:
            return self.entries[str(dn)]
        except KeyError:
            raise errors.NotFound(reason=str(dn))

    def update_entry(self, entry):
        self.updated.append(entry)

    def find_entries(self, filter=None, base_dn=None, scope=None,
                     attrs_list=None):
        return [e for e in self.entries.values()
                if 'ipaNTFallbackPrimaryGroup' in e], False


TDO_DN = DN('cn=b.test,cn=ad,cn=trusts,dc=ipa,dc=test')


def tdo_attrs(sid=SID):
    return kdb.tdo_attributes('b.test', 'B', 'secret', 3, False, 0, sid)


def test_the_sid_is_on_the_tdo_when_it_is_known():
    assert tdo_attrs()['ipaNTTrustedDomainSID'] == SID
    assert 'ipaNTTrustedDomainSID' not in tdo_attrs(None)


def test_a_new_tdo_is_added_as_an_object():
    ldap = FakeLdap()
    assert kdb._upsert_tdo(ldap, TDO_DN, tdo_attrs()) is False
    assert ldap.entries[str(TDO_DN)]['ipaNTTrustedDomainSID'] == SID


def test_an_existing_tdo_gets_the_new_secret_and_the_missing_class():
    old = {'dn': TDO_DN, 'objectclass': ['ipaNTTrustedDomain'],
           'ipaNTTrustPartner': ['b.test'], 'ipanttrustdirection': ['3']}
    ldap = FakeLdap([old])
    assert kdb._upsert_tdo(ldap, TDO_DN, tdo_attrs()) is True
    assert len(ldap.updated) == 1
    entry = ldap.updated[0]
    assert entry['ipaNTTrustedDomainSID'] == [SID]
    assert 'posixaccount' in [c.lower() for c in entry['objectclass']]
    # the class it has is not added twice
    assert [c.lower() for c in entry['objectclass']].count(
        'ipanttrusteddomain') == 1


def test_an_unchanged_tdo_is_not_an_error():
    ldap = FakeLdap([{'dn': TDO_DN, 'objectclass': [],
                      'ipanttrustdirection': ['3']}])
    ldap.update_entry = mock.Mock(side_effect=errors.EmptyModlist())
    assert kdb._upsert_tdo(ldap, TDO_DN, tdo_attrs()) is True


@pytest.mark.parametrize('existing', ['1', '2'])
def test_existing_trust_direction_cannot_change(existing):
    old = {'dn': TDO_DN, 'objectclass': [],
           'ipanttrustdirection': [existing]}
    ldap = FakeLdap([old])
    with pytest.raises(errors.ValidationError, match='Delete the existing'):
        kdb._upsert_tdo(ldap, TDO_DN, tdo_attrs())
    assert old['ipanttrustdirection'] == [existing]
    assert not ldap.updated


def test_a_principal_is_added_with_its_alias_and_read_access():
    ldap = FakeLdap()
    env = mock.Mock(basedn=DN('dc=ipa,dc=test'))
    princ = dict(principal='krbtgt/B@IPA.TEST', alias='B$@IPA.TEST',
                 password='secret', disabled=True, agent_permission=True)
    with mock.patch.object(kdb, 'set_principal_key') as set_key:
        kdb._upsert_principal(ldap, env, TDO_DN, princ, [18])
    entry, = ldap.entries.values()
    assert entry['krbPrincipalName'] == ['krbtgt/B@IPA.TEST', 'B$@IPA.TEST']
    assert entry['krbTicketFlags'] == [str(kdb.KRB_DISALLOW_ALL_TIX)]
    assert 'ipaAllowedOperations' in entry['objectClass']
    set_key.assert_called_once_with(ldap, 'krbtgt/B@IPA.TEST', 'secret', [18])


def test_the_fallback_gid_is_that_of_the_group_the_domain_names():
    group_dn = 'cn=Default SMB Group,cn=groups,cn=accounts,dc=ipa,dc=test'
    ldap = FakeLdap([
        {'dn': DN('cn=ipa.test,cn=ad,cn=etc,dc=ipa,dc=test'),
         'ipaNTFallbackPrimaryGroup': [group_dn]},
        {'dn': DN(group_dn), 'gidNumber': ['1234']}])
    env = mock.Mock(basedn=DN('dc=ipa,dc=test'))
    assert kdb._get_fallback_gid(ldap, env) == 1234


def test_without_a_domain_object_the_fallback_gid_is_root():
    env = mock.Mock(basedn=DN('dc=ipa,dc=test'))
    assert kdb._get_fallback_gid(FakeLdap(), env) == 0


@pytest.mark.parametrize('sid', ['S-1-5-21-1-2-3', 'S-1-5-21-10-20-30'])
def test_domain_sids_match(sid):
    assert kdb.DOMAIN_SID_RE.fullmatch(sid)


@pytest.mark.parametrize('sid', ['S-1-5-21-1-2', 'S-1-5-32-544',
                                 'S-1-5-21-1-2-3-4', 'x S-1-5-21-1-2-3'])
def test_other_sids_do_not(sid):
    assert not kdb.DOMAIN_SID_RE.fullmatch(sid)
