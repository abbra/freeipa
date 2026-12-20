#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from ipalib import errors
from ipapython.dn import DN
from ipaserver import ipa_trust_kdb
from ipaserver.plugins import idrange as idrange_mod
from ipaserver.plugins import trust as trust_mod


def _make_trust_add(domain='ipa.test', realm='IPA.TEST'):
    realmdomains_show = MagicMock(
        return_value={'result': {'associateddomain': [domain]}}
    )
    trustconfig_show = MagicMock(
        return_value={
            'result': {'ipantsecurityidentifier': ['S-1-5-21-1-2-3']}
        }
    )
    idrange_show = MagicMock(side_effect=errors.NotFound(reason='not found'))
    idrange_add = MagicMock()
    cmd_ns = SimpleNamespace(
        realmdomains_show=realmdomains_show,
        trustconfig_show=trustconfig_show,
        idrange_show=idrange_show,
        idrange_add=idrange_add,
    )

    class _CmdDict:
        def __getitem__(self, key):
            return getattr(cmd_ns, key)

        def __getattr__(self, key):
            return getattr(cmd_ns, key)

    fake_api = SimpleNamespace(
        env=SimpleNamespace(domain=domain, realm=realm),
        Command=_CmdDict(),
    )
    return SimpleNamespace(api=fake_api, trustinstance=None)


class TestTrustAddGuards:
    def test_self_trust_by_realm_rejected(self):
        cmd = _make_trust_add(domain='ipa.test', realm='IPA.TEST')
        with pytest.raises(errors.ValidationError):
            trust_mod.trust_add.validate_options(
                cmd, 'IPA.TEST', trust_type='ipa', trust_secret='sec')

    def test_trusted_sid_rejected_for_ad_trust(self):
        cmd = _make_trust_add()
        with pytest.raises(errors.ValidationError):
            trust_mod.trust_add.validate_options(
                cmd, 'ad.test', trust_type='ad', trust_secret='sec',
                trusted_sid='S-1-5-21-9-8-7')

    def test_trusted_ranges_rejected_for_ad_trust(self):
        cmd = _make_trust_add()
        with pytest.raises(errors.ValidationError):
            trust_mod.trust_add.validate_options(
                cmd, 'ad.test', trust_type='ad', trust_secret='sec',
                trusted_ranges=('10000:1000',))

    def test_trusted_ranges_conflicts_with_base_id(self):
        cmd = _make_trust_add()
        with pytest.raises(errors.ValidationError):
            trust_mod.trust_add.validate_options(
                cmd, 'b.test', trust_type='ipa', trust_secret='sec',
                trusted_ranges=('10000:1000',), base_id=10000)

    def test_trusted_sid_invalid_format_rejected(self):
        cmd = _make_trust_add()
        with pytest.raises(errors.ValidationError):
            trust_mod.trust_add.validate_options(
                cmd, 'b.test', trust_type='ipa', trust_secret='sec',
                trusted_sid='not-a-sid')

    def test_trusted_sid_matching_local_sid_rejected(self):
        cmd = _make_trust_add()
        with pytest.raises(errors.ValidationError):
            trust_mod.trust_add.validate_options(
                cmd, 'b.test', trust_type='ipa', trust_secret='sec',
                trusted_sid='S-1-5-21-1-2-3')

    def test_validate_range_rejects_existing_non_posix_range_for_ipa(self):
        cmd = _make_trust_add()
        cmd.api.Command.idrange_show.side_effect = None
        cmd.api.Command.idrange_show.return_value = {
            'result': {'iparangetype': ['ipa-ad-trust']}
        }
        with pytest.raises(errors.ValidationError,
                           match='ipa-ad-trust-posix'):
            trust_mod.trust_add.validate_range(cmd, 'b.test', trust_type='ipa')

    def test_validate_range_rejects_trusted_ranges_with_old_range(self):
        cmd = _make_trust_add()
        cmd.api.Command.idrange_show.side_effect = None
        cmd.api.Command.idrange_show.return_value = {
            'result': {'iparangetype': ['ipa-ad-trust-posix']}
        }
        with pytest.raises(errors.ValidationError):
            trust_mod.trust_add.validate_range(
                cmd, 'b.test', trust_type='ipa',
                trusted_ranges=('10000:1000',))

    def test_add_range_rejects_non_posix_for_ipa_trust(self):
        cmd = _make_trust_add()
        with pytest.raises(errors.ValidationError,
                           match='ipa-ad-trust-posix'):
            trust_mod.add_range(
                cmd.api, None, 'B.TEST_id_range', 'S-1-5-21-9-8-7',
                'b.test', trust_type='ipa', range_type='ipa-ad-trust')


class TestIdrangeGuards:
    def _make_idrange_obj(self, is_ipa):
        obj = SimpleNamespace(
            is_ipa_trust_sid=MagicMock(return_value=is_ipa),
            validate_trusted_domain_sid=MagicMock(),
            check_range_type_mod=MagicMock(),
            check_ids_in_modified_range=MagicMock(),
        )
        return obj

    def test_idrange_add_rejects_non_posix_for_ipa_sid(self):
        cmd = SimpleNamespace(obj=self._make_idrange_obj(True))
        entry = {
            'objectclass': [],
            'ipanttrusteddomainsid': 'S-1-5-21-9-8-7',
            'iparangetype': 'ipa-ad-trust',
            'ipabaserid': 0,
        }
        with pytest.raises(errors.ValidationError,
                           match='ipa-ad-trust-posix'):
            idrange_mod.idrange_add.pre_callback(
                cmd, MagicMock(), DN('cn=r'), entry, [], 'r')

    def test_idrange_add_defaults_to_posix_for_ipa_sid(self):
        cmd = SimpleNamespace(obj=self._make_idrange_obj(True))
        entry = {
            'objectclass': [],
            'ipanttrusteddomainsid': 'S-1-5-21-9-8-7',
        }
        idrange_mod.idrange_add.pre_callback(
            cmd, MagicMock(), DN('cn=r'), entry, [], 'r')
        assert entry['iparangetype'] == 'ipa-ad-trust-posix'
        assert entry['ipabaserid'] == 0

    def test_idrange_mod_rejects_non_posix_for_ipa_sid(self):
        cmd = SimpleNamespace(
            obj=self._make_idrange_obj(True),
            api=SimpleNamespace(env=SimpleNamespace(realm='IPA.TEST')),
        )
        ldap = MagicMock()
        old_data = {
            'cn': ['r'],
            'iparangetype': ['ipa-ad-trust'],
            'ipanttrusteddomainsid': ['S-1-5-21-9-8-7'],
            'objectclass': ['ipaIDrange'],
        }
        old_entry = MagicMock()
        old_entry.__getitem__.side_effect = old_data.__getitem__
        old_entry.__contains__.side_effect = old_data.__contains__
        old_entry.get.side_effect = old_data.get
        old_entry.single_value = {'ipanttrusteddomainsid': 'S-1-5-21-9-8-7'}
        ldap.get_entry.return_value = old_entry
        with pytest.raises(errors.ValidationError,
                           match='ipa-ad-trust-posix'):
            idrange_mod.idrange_mod.pre_callback(
                cmd, ldap, DN('cn=r'),
                {'ipanttrusteddomainsid': 'S-1-5-21-9-8-7'}, [], 'r')


class TestEstablishIpaTrustGuards:
    def _make_api(self):
        ldap = MagicMock()
        ldap.get_entry.return_value = MagicMock(single_value={})
        ldap.find_entries.side_effect = errors.NotFound(reason='none')
        return SimpleNamespace(
            env=SimpleNamespace(
                domain='ipa.test',
                realm='IPA.TEST',
                container_adtrusts=DN('cn=ad,cn=trusts'),
                container_cifsdomains=DN(('cn', 'ad'), ('cn', 'etc')),
                basedn=DN('dc=ipa,dc=test'),
            ),
            Backend=SimpleNamespace(ldap2=ldap),
        )

    def test_self_trust_rejected(self):
        with pytest.raises(errors.ValidationError):
            ipa_trust_kdb.establish_ipa_trust(
                self._make_api(), 'ipa.test', 'secret',
                ipa_trust_kdb.LSA_TRUST_DIRECTION_INBOUND)

    def test_empty_secret_rejected(self):
        with pytest.raises(errors.ValidationError):
            ipa_trust_kdb.establish_ipa_trust(
                self._make_api(), 'b.test', '',
                ipa_trust_kdb.LSA_TRUST_DIRECTION_INBOUND)

    def test_invalid_direction_rejected(self):
        with pytest.raises(errors.ValidationError):
            ipa_trust_kdb.establish_ipa_trust(
                self._make_api(), 'b.test', 'secret', 0)
        with pytest.raises(errors.ValidationError):
            ipa_trust_kdb.establish_ipa_trust(
                self._make_api(), 'b.test', 'secret', 0x4)

    def test_flatname_collision_rejected(self):
        with pytest.raises(errors.ValidationError):
            ipa_trust_kdb.establish_ipa_trust(
                self._make_api(), 'ipa.other.test', 'secret',
                ipa_trust_kdb.LSA_TRUST_DIRECTION_INBOUND)

    def test_local_sid_collision_rejected(self):
        api = self._make_api()
        cifs_entry = MagicMock()
        cifs_entry.single_value = {'ipantsecurityidentifier': 'S-1-5-21-1-2-3'}
        api.Backend.ldap2.get_entry.side_effect = [MagicMock(), cifs_entry]
        with pytest.raises(errors.ValidationError, match='local domain SID'):
            ipa_trust_kdb.establish_ipa_trust(
                api, 'b.test', 'secret',
                ipa_trust_kdb.LSA_TRUST_DIRECTION_INBOUND,
                sid='S-1-5-21-1-2-3')

    def test_duplicate_sid_across_trusts_rejected(self):
        api = self._make_api()
        api.Backend.ldap2.get_entry.side_effect = [
            MagicMock(),
            errors.NotFound(reason='no cifs'),
        ]
        other = MagicMock()
        other.single_value = {'cn': 'other.test'}
        api.Backend.ldap2.find_entries.side_effect = None
        api.Backend.ldap2.find_entries.return_value = ([other], False)
        with pytest.raises(errors.ValidationError, match='already used'):
            ipa_trust_kdb.establish_ipa_trust(
                api, 'b.test', 'secret',
                ipa_trust_kdb.LSA_TRUST_DIRECTION_INBOUND,
                sid='S-1-5-21-9-8-7')
