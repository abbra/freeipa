#
# Copyright (C) 2026 FreeIPA Contributors, see 'COPYING' for license.
#
"""Unit tests for Default Trust View setup and Samba-free ID override
resolution.
"""
from __future__ import absolute_import

from types import SimpleNamespace
from unittest import mock

import pytest

from ipalib import errors
from ipapython.dn import DN
from ipaserver import dcerpc_common
from ipaserver.install import adtrustinstance
from ipaserver.install.plugins import adtrust as adtrust_update
from ipaserver.plugins import idviews


def _collect_steps(fulltrust):
    fake_env = SimpleNamespace(
        host='ipa1.a.test',
        realm='A.TEST',
        domain='a.test',
        container_trusts=DN(('cn', 'trusts')),
        container_sysaccounts=DN(('cn', 'sysaccounts'), ('cn', 'etc')),
        container_cifsdomains=DN(('cn', 'ad'), ('cn', 'etc')),
        container_service=DN(('cn', 'services'), ('cn', 'accounts')),
        container_host=DN(('cn', 'computers'), ('cn', 'accounts')),
    )
    with mock.patch.object(adtrustinstance.api, 'env', fake_env), \
         mock.patch.object(adtrustinstance.ADTRUSTInstance, 'start_creation'):
        inst = adtrustinstance.ADTRUSTInstance(fulltrust=fulltrust)
        inst.enable_compat = False
        inst.add_sids = False
        inst.create_instance()
    return [step[0] for step in inst.steps]


class TestADTRUSTInstanceSteps:
    def test_non_fulltrust_creates_default_trust_view_without_samba(self):
        steps = _collect_steps(fulltrust=False)
        for expected in (
            'adding RID bases',
            'creating samba domain object',
            'adding admin(group) SIDs',
            'activating sidgen task',
            'adding fallback group',
            'adding Default Trust View',
        ):
            assert expected in steps

        for samba_only in (
            'writing samba config file',
            'configuring samba-dcerpcd service',
            'creating samba config registry',
            'configuring smbd to start on boot',
            'starting CIFS services',
        ):
            assert samba_only not in steps

    def test_fulltrust_creates_default_trust_view_and_samba(self):
        steps = _collect_steps(fulltrust=True)
        for expected in (
            'adding Default Trust View',
            'writing samba config file',
            'configuring samba-dcerpcd service',
            'creating samba config registry',
            'configuring smbd to start on boot',
            'starting CIFS services',
        ):
            assert expected in steps


class TestUpdateDefaultTrustView:
    def _make_updater(self, ldap_side_effect=None, adtrust_enabled=False):
        fake_api = mock.MagicMock()
        fake_api.env.container_views = DN(('cn', 'views'), ('cn', 'accounts'))
        fake_api.env.basedn = DN(('dc', 'a'), ('dc', 'test'))
        fake_api.Command.adtrust_is_enabled.return_value = {
            'result': adtrust_enabled
        }
        if ldap_side_effect is not None:
            fake_api.Backend.ldap2.get_entry.side_effect = ldap_side_effect
        updater = adtrust_update.update_default_trust_view(fake_api)
        return updater

    def test_creates_default_trust_view_when_adtrust_disabled(self):
        updater = self._make_updater(
            ldap_side_effect=errors.NotFound(reason='not found'),
            adtrust_enabled=False,
        )
        restart, updates = updater.execute()
        assert restart is False
        assert len(updates) == 1
        expected_dn = DN(
            ('cn', 'Default Trust View'),
            ('cn', 'views'),
            ('cn', 'accounts'),
            ('dc', 'a'),
            ('dc', 'test'),
        )
        assert updates[0]['dn'] == expected_dn
        assert all(isinstance(item['value'], bytes)
                   for item in updates[0]['default'])
        attrs = {item['attr']: item['value'] for item in updates[0]['default']}
        assert attrs['cn'] == b'Default Trust View'

    def test_skips_when_default_trust_view_already_exists(self):
        updater = self._make_updater(
            ldap_side_effect=None,
            adtrust_enabled=False,
        )
        restart, updates = updater.execute()
        assert restart is False
        assert updates == []


class TestSIDParsing:
    @pytest.mark.parametrize('sid,expected', [
        ('S-1-5-21-100-200-300', (1, 5, (21, 100, 200, 300))),
        ('S-1-5-21-100-200-300-1001', (1, 5, (21, 100, 200, 300, 1001))),
        ('S-1-5-32-546', (1, 5, (32, 546))),
    ])
    def test_valid_sids(self, sid, expected):
        assert dcerpc_common.parse_sid(sid) == expected
        assert dcerpc_common.is_sid_valid(sid) is True

    @pytest.mark.parametrize('sid', [
        '',
        None,
        123,
        'not-a-sid',
        'S-2-5-21-100',
        'S-1-5',
        'S-1-5--100',
        'S-1-5-21-4294967296',
        'S-1-281474976710656-21-100',
        'S-1-5-' + '-'.join(['1'] * 16),
    ])
    def test_invalid_sids(self, sid):
        with pytest.raises(ValueError):
            dcerpc_common.parse_sid(sid)
        assert dcerpc_common.is_sid_valid(sid) is False


class _FakeEntry:
    def __init__(self, dn, data):
        self.dn = dn
        self._data = data
        self.single_value = {k: v[0] if isinstance(v, list) else v
                             for k, v in data.items()}

    def __getitem__(self, key):
        return self._data[key]

    def __setitem__(self, key, value):
        self._data[key] = value

    def get(self, key, default=None):
        return self._data.get(key, default)


class TestTrustDomainValidator:
    DOM_SID = 'S-1-5-21-111-222-333'
    USER_SID = 'S-1-5-21-111-222-333-1001'

    def _make_api(self):
        fake_api = mock.MagicMock()
        fake_api.env.domain = 'a.test'
        fake_api.env.basedn = DN(('dc', 'a'), ('dc', 'test'))
        fake_api.env.container_cifsdomains = DN(('cn', 'ad'), ('cn', 'etc'))
        fake_api.env.container_trusts = DN(('cn', 'trusts'))
        ldap = fake_api.Backend.ldap2
        ldap.make_filter.return_value = '(objectClass=ipaNTTrustedDomain)'
        ldap.get_entry.return_value = _FakeEntry(
            DN(('cn', 'a.test'), ('cn', 'ad'), ('cn', 'etc'),
               ('dc', 'a'), ('dc', 'test')),
            {
                'ipantflatname': ['ATEST'],
                'ipantsecurityidentifier': ['S-1-5-21-1-2-3'],
            },
        )
        ldap.find_entries.return_value = (
            [
                _FakeEntry(
                    DN(('cn', 'b.test'), ('cn', 'ad'), ('cn', 'trusts'),
                       ('dc', 'a'), ('dc', 'test')),
                    {
                        'ipanttrustpartner': ['b.test'],
                        'ipantflatname': ['BTEST'],
                        'ipanttrusteddomainsid': [self.DOM_SID],
                    },
                )
            ],
            False,
        )
        return fake_api

    def test_is_configured_and_get_trusted_domains(self):
        validator = dcerpc_common.TrustDomainValidator(self._make_api())
        assert validator.is_configured() is True
        assert validator.flatname == 'ATEST'
        assert validator.sid == 'S-1-5-21-1-2-3'
        assert validator.domain == 'a.test'

        domains = validator.get_trusted_domains()
        assert domains['B.TEST'] == ('btest', self.DOM_SID)

    def test_get_domain_by_sid_exact_and_prefix(self):
        validator = dcerpc_common.TrustDomainValidator(self._make_api())
        assert validator.is_configured() is True

        assert validator.get_domain_by_sid(
            self.DOM_SID, exact_match=True) == 'b.test'
        assert validator.get_domain_by_sid(self.USER_SID) == 'b.test'
        assert validator.is_trusted_domain_sid_valid(self.DOM_SID) is True
        assert validator.is_trusted_domain_sid_valid(self.USER_SID) is False
        assert validator.is_trusted_sid_valid(self.USER_SID) is True
        assert validator.is_trusted_sid_valid('S-1-5-21-9-9-9-1001') is False

    def test_sssd_resolution_methods(self):
        validator = dcerpc_common.TrustDomainValidator(self._make_api())
        assert validator.is_configured() is True

        fake_sss = SimpleNamespace(
            SID_KEY='sid',
            NAME_KEY='name',
            TYPE_KEY='type',
            ID_USER=1,
            ID_GROUP=2,
            ID_BOTH=3,
            getsidbyname=mock.Mock(return_value={
                'buser@b.test': {'sid': self.USER_SID, 'type': 3},
            }),
            getnamebysid=mock.Mock(return_value={
                self.USER_SID: {'name': 'buser@b.test', 'type': 3},
            }),
        )
        fake_map = {1: 'user', 2: 'group', 3: 'both'}
        with mock.patch.object(dcerpc_common, 'pysss_nss_idmap', fake_sss), \
             mock.patch.object(
                 dcerpc_common, 'pysss_type_key_translation_dict', fake_map):
            assert validator.get_trusted_domain_object_sid(
                'buser@b.test') == self.USER_SID
            assert validator.get_trusted_domain_object_type(
                'buser@b.test') == 'both'
            assert validator.get_trusted_domain_object_type(
                self.USER_SID) == 'both'
            assert validator.get_trusted_domain_object_from_sid(
                self.USER_SID) == 'buser@b.test'


class TestIdviewsWithoutDcerpc:
    DOM_SID = 'S-1-5-21-111-222-333'
    USER_SID = 'S-1-5-21-111-222-333-1001'

    def test_resolve_object_and_anchor_without_samba(self):
        fake_ldap = mock.MagicMock()
        fake_ldap.get_entry.side_effect = [
            errors.NotFound(reason='not an IPA user'),
            _FakeEntry(
                DN(('cn', 'a.test')),
                {
                    'ipantflatname': ['ATEST'],
                    'ipantsecurityidentifier': ['S-1-5-21-1-2-3'],
                },
            ),
            _FakeEntry(
                DN(('cn', 'a.test')),
                {
                    'ipantflatname': ['ATEST'],
                    'ipantsecurityidentifier': ['S-1-5-21-1-2-3'],
                },
            ),
        ]
        fake_ldap.make_filter.return_value = '(objectClass=ipaNTTrustedDomain)'
        fake_ldap.find_entries.return_value = (
            [
                _FakeEntry(
                    DN(('cn', 'b.test')),
                    {
                        'ipanttrustpartner': ['b.test'],
                        'ipantflatname': ['BTEST'],
                        'ipanttrusteddomainsid': [self.DOM_SID],
                    },
                )
            ],
            False,
        )

        fake_api = mock.MagicMock()
        fake_api.env.domain = 'a.test'
        fake_api.env.basedn = DN(('dc', 'a'), ('dc', 'test'))
        fake_api.env.container_cifsdomains = DN(('cn', 'ad'), ('cn', 'etc'))
        fake_api.env.container_trusts = DN(('cn', 'trusts'))
        fake_api.Backend.ldap2 = fake_ldap
        fake_api.Object.__getitem__.return_value.get_dn.return_value = (
            DN(('uid', 'buser@b.test'))
        )

        fake_sss = SimpleNamespace(
            SID_KEY='sid',
            NAME_KEY='name',
            TYPE_KEY='type',
            ID_USER=1,
            ID_GROUP=2,
            ID_BOTH=3,
            getsidbyname=mock.Mock(return_value={
                'buser@b.test': {'sid': self.USER_SID, 'type': 3},
            }),
            getnamebysid=mock.Mock(return_value={
                self.USER_SID: {'name': 'buser@b.test', 'type': 3},
            }),
        )
        fake_map = {1: 'user', 2: 'group', 3: 'both'}

        with mock.patch.object(idviews, '_dcerpc_bindings_installed', False), \
             mock.patch.object(idviews, 'api', fake_api), \
             mock.patch.object(dcerpc_common, 'pysss_nss_idmap', fake_sss), \
             mock.patch.object(
                 dcerpc_common, 'pysss_type_key_translation_dict', fake_map):
            anchor = idviews.resolve_object_to_anchor(
                fake_ldap, 'user', 'buser@b.test', False)
            assert anchor == ':SID:' + self.USER_SID

            name = idviews.resolve_anchor_to_object_name(
                fake_ldap, 'user', anchor)
            assert name == 'buser@b.test'


class TestTrustdomainFindBlocklist:
    def test_post_callback_handles_missing_blocklist(self):
        from ipaserver.plugins import trust as trust_mod

        fake_ldap = mock.MagicMock()
        fake_ldap.get_entry.return_value = _FakeEntry(
            DN(('cn', 'b.test')),
            {'cn': ['b.test']},
        )
        entries = [_FakeEntry(DN(('cn', 'b.test')), {
            'ipanttrusteddomainsid': ['S-1-5-21-111-222-333'],
        })]

        fake_self = SimpleNamespace(obj=mock.MagicMock())
        fake_self.obj.get_dn.return_value = DN(('cn', 'b.test'))

        truncated = trust_mod.trustdomain_find.post_callback(
            fake_self, fake_ldap, entries, False, 'b.test')
        assert truncated is False
        assert entries[0]['domain_enabled'] == [True]
