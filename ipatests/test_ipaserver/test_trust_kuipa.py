#
# Copyright (C) 2026 FreeIPA Contributors, see 'COPYING' for license.
#
"""Unit tests for the kuipa side of IPA-to-IPA trusts
(ipaserver/plugins/trust.py): invitations, the oddjob helpers that run
kuipad, and where the trusted domain objects live.
"""
from __future__ import absolute_import

import io
import json
from types import SimpleNamespace
from unittest import mock

import dbus
import ldap
import pytest

from ipalib import errors
from ipapython.dn import DN

from ipaserver import trust_remote
from ipaserver.plugins import trust as trust_mod

INVITATION = 'ipa-ku-trust1:B.TEST:VGhpcyBpcyBhbiBhbmNob3I:2:c2VjcmV0LXNlY3JldA'
ESTABLISHED = ('trusted realm B.TEST (domain b.test, servers ["ipa1.b.test"])\n'
               'confirmation code: 0123-4567\n')


def options(**extra):
    opts = {'kuipa_invitation': INVITATION, 'realm_server': 'ipa1.b.test'}
    opts.update(extra)
    return opts


class TestValidateKuipaInvitation:
    @pytest.mark.parametrize('direction', ['2', '3'])
    def test_accepts_an_invitation_of_the_domain(self, direction):
        invitation = INVITATION.replace(':2:', ':' + direction + ':')
        trust_mod._validate_kuipa_invitation(
            'b.test', **options(kuipa_invitation=invitation))
        trust_mod._validate_kuipa_invitation(
            'b.test', **options(trust_type='ipa', kuipa_invitation=invitation))

    def test_realm_must_be_the_domain_upper_cased(self):
        with pytest.raises(errors.ValidationError):
            trust_mod._validate_kuipa_invitation('c.test', **options())

    @pytest.mark.parametrize('invitation', [
        'ipa-ku-trust1:B.TEST:anchor:secret',
        'ipa-ku-trust2:B.TEST:anchor:2:secret',
        'ipa-ku-trust1:B.TEST:anchor:2',
        'ipa-ku-trust1:B.TEST:anchor:1:secret',
        'ipa-ku-trust1:B.TEST:anchor:2:secret:more',
        # a line break would start another argument of the oddjob helper
        INVITATION + '\nipa1.b.test',
        INVITATION + ' ',
    ])
    def test_rejects_what_is_not_an_invitation(self, invitation):
        with pytest.raises(errors.ValidationError):
            trust_mod._validate_kuipa_invitation(
                'b.test', **options(kuipa_invitation=invitation))

    @pytest.mark.parametrize('server', [
        None, '', 'ipa1.b.test\nipa2.b.test', 'ipa1.b.test;id', '$(id)'])
    def test_requires_a_plain_server_name(self, server):
        with pytest.raises(errors.ValidationError):
            trust_mod._validate_kuipa_invitation(
                'b.test', **options(realm_server=server))

    @pytest.mark.parametrize('name', [
        'realm_admin', 'realm_passwd', 'otp', 'trust_secret', 'ca_chain'])
    def test_excludes_the_other_ways_to_establish_a_trust(self, name):
        with pytest.raises(errors.ValidationError):
            trust_mod._validate_kuipa_invitation(
                'b.test', **options(**{name: 'x'}))

    def test_only_for_ipa_trusts(self):
        with pytest.raises(errors.ValidationError):
            trust_mod._validate_kuipa_invitation(
                'b.test', **options(trust_type='ad'))


@pytest.fixture
def system_bus():
    """The D-Bus interface of the oddjob helpers"""
    with mock.patch.object(trust_mod.dbus, 'SystemBus') as bus:
        iface = mock.Mock()
        with mock.patch.object(trust_mod.dbus, 'Interface',
                               return_value=iface):
            yield bus.return_value, iface


class TestKuipaOddjob:
    def test_returns_the_output_of_the_helper(self, system_bus):
        bus, iface = system_bus
        iface.kuipa_trust_invitation.return_value = (0, f'{INVITATION}\n', '')
        assert trust_mod.kuipa_oddjob(
            'kuipa_trust_invitation', 3) == INVITATION
        # oddjob takes strings, and the call may take long
        iface.kuipa_trust_invitation.assert_called_once_with(
            '3', timeout=trust_mod.ODDJOB_TIMEOUT)
        bus.close.assert_called_once_with()

    def test_failure_of_the_helper_reports_its_error(self, system_bus):
        bus, iface = system_bus
        iface.kuipa_establish_trust.return_value = (1, '', 'no usable server')
        with pytest.raises(errors.ExecutionError, match='no usable server'):
            trust_mod.kuipa_establish_trust(INVITATION, 'ipa1.b.test')
        bus.close.assert_called_once_with()

    def test_missing_oddjob_service_is_an_execution_error(self, system_bus):
        bus, _iface = system_bus
        bus.get_object.side_effect = dbus.DBusException('no such service')
        with pytest.raises(errors.ExecutionError, match='no such service'):
            trust_mod.kuipa_oddjob('kuipa_trust_invitation', 7)
        bus.close.assert_called_once_with()

    @pytest.mark.parametrize('two_way', [False, True])
    def test_establish_passes_requested_direction(self, system_bus, two_way):
        _bus, iface = system_bus
        iface.kuipa_establish_trust.return_value = (0, ESTABLISHED, '')
        assert trust_mod.kuipa_establish_trust(
            INVITATION, 'ipa1.b.test', two_way) == '0123-4567'
        iface.kuipa_establish_trust.assert_called_once_with(
            INVITATION, 'ipa1.b.test', str(two_way).lower(),
            timeout=trust_mod.ODDJOB_TIMEOUT)

    def test_establish_without_a_code_is_an_error(self, system_bus):
        _bus, iface = system_bus
        iface.kuipa_establish_trust.return_value = (
            0, 'trusted realm B.TEST\n', '')
        with pytest.raises(errors.ExecutionError, match='confirmation code'):
            trust_mod.kuipa_establish_trust(INVITATION, 'ipa1.b.test')

    def test_confirm_passes_domain_and_code(self, system_bus):
        _bus, iface = system_bus
        iface.kuipa_confirm_trust.return_value = (0, 'trusted realm A.TEST', '')
        trust_mod.kuipa_confirm_trust('A.Test', '0123-4567')
        iface.kuipa_confirm_trust.assert_called_once_with(
            'a.test', '0123-4567', timeout=trust_mod.ODDJOB_TIMEOUT)

    def test_a_refused_confirmation_reports_kuipad(self, system_bus):
        _bus, iface = system_bus
        iface.kuipa_confirm_trust.return_value = (
            1, '', 'no pending trust with this domain and confirmation code')
        with pytest.raises(errors.ExecutionError, match='no pending trust'):
            trust_mod.kuipa_confirm_trust('a.test', '0123-4567')


class TestValidateKuipaConfirm:
    @pytest.mark.parametrize('code', [
        '0123-4567', '01234567', ' 0123-4567 ', '0123 4567'])
    def test_accepts_and_normalizes_a_code(self, code):
        assert trust_mod._validate_kuipa_confirm(
            kuipa_confirm=code) == '0123-4567'
        assert trust_mod._validate_kuipa_confirm(
            kuipa_confirm=code, trust_type='ipa') == '0123-4567'

    @pytest.mark.parametrize('code', [
        '', '0123-456', '0123-45678', '012a-4567', '0123--4567',
        '0123-4567\nx', '\u0661\u0662\u0663\u0664-4567'])
    def test_rejects_what_is_not_a_code(self, code):
        with pytest.raises(errors.ValidationError):
            trust_mod._validate_kuipa_confirm(kuipa_confirm=code)

    @pytest.mark.parametrize('name', [
        'realm_admin', 'realm_passwd', 'otp', 'trust_secret',
        'kuipa_invitation', 'ca_chain', 'trusted_sid', 'trusted_ranges',
        'outbound'])
    def test_excludes_the_other_ways_to_establish_a_trust(self, name):
        with pytest.raises(errors.ValidationError):
            trust_mod._validate_kuipa_confirm(
                kuipa_confirm='0123-4567', **{name: 'x'})

    def test_only_for_ipa_trusts(self):
        with pytest.raises(errors.ValidationError):
            trust_mod._validate_kuipa_confirm(
                kuipa_confirm='0123-4567', trust_type='ad')


@pytest.mark.parametrize('two_way', [False, True])
def test_invite_passes_requested_direction(monkeypatch, two_way):
    monkeypatch.setattr(trust_mod, 'principal_has_privilege',
                        lambda *args: True)
    oddjob = mock.Mock(return_value=INVITATION)
    monkeypatch.setattr(trust_mod, 'kuipa_oddjob', oddjob)
    command = SimpleNamespace(api=mock.Mock())
    command.api.Command.domainlevel_get.return_value = {'result': 2}
    trust_mod.trust_invite.execute(command, days=7, bidirectional=two_way)
    oddjob.assert_called_once_with(
        'kuipa_trust_invitation', 7, str(two_way).lower())


@pytest.mark.parametrize('operation,options', [
    ('invite', {}),
    ('add', {'trust_secret': 'secret'}),
    ('add', {'kuipa_invitation': INVITATION}),
    ('add', {'kuipa_confirm': '0123-4567'}),
    ('add', {'realm_admin': 'admin', 'realm_passwd': 'password'}),
    ('add', {'realm_admin': 'admin', 'realm_passwd': 'password',
             'otp': '123456'}),
    ('add', {}),
])
def test_low_local_domain_level_blocks_ipa_trust(monkeypatch, operation,
                                                 options):
    monkeypatch.setattr(trust_mod, 'principal_has_privilege',
                        lambda *args: True)
    command = mock.Mock()
    command.api.Command.domainlevel_get.return_value = {'result': 1}
    if operation == 'invite':
        oddjob = mock.Mock()
        monkeypatch.setattr(trust_mod, 'kuipa_oddjob', oddjob)
        with pytest.raises(errors.ValidationError, match='domain level'):
            trust_mod.trust_invite.execute(command, days=7)
        oddjob.assert_not_called()
    else:
        command.validate_options.return_value = (False, 'ipa')
        with pytest.raises(errors.ValidationError, match='domain level'):
            trust_mod.trust_add._execute(command, 'b.test', **options)
        command.validate_range.assert_not_called()
        command.execute_ipa.assert_not_called()


def test_ad_trust_does_not_check_domain_level(monkeypatch):
    monkeypatch.setattr(trust_mod, 'principal_has_privilege',
                        lambda *args: True)
    command = mock.Mock()
    command.validate_options.return_value = (False, 'ad')
    command.validate_range.side_effect = errors.NotFound(reason='stop')
    with pytest.raises(errors.NotFound):
        trust_mod.trust_add._execute(command, 'b.test', trust_type='ad')
    command.api.Command.domainlevel_get.assert_not_called()


def kuipa_command():
    """A trust_add stand-in for execute_ipa's kuipa branches"""
    command = SimpleNamespace(obj=mock.Mock(), api=mock.Mock(),
                              realm_server='ipa1.b.test')
    command.api.env.domain = 'a.test'
    command.msg_summary_kuipa = trust_mod.trust_add.msg_summary_kuipa
    return command


def test_invitation_summary_tells_the_code(monkeypatch):
    oddjob = mock.Mock(return_value=ESTABLISHED)
    monkeypatch.setattr(trust_mod, 'kuipa_oddjob', oddjob)
    ret = trust_mod.trust_add.execute_ipa(
        kuipa_command(), False, 'b.test', kuipa_invitation=INVITATION,
        realm_server='ipa1.b.test')
    assert '0123-4567' in ret['summary']
    assert ('ipa trust-add a.test --type ipa --kuipa-confirm 0123-4567'
            in ret['summary'])


def test_confirm_runs_kuipad_before_anything_else(monkeypatch):
    oddjob = mock.Mock(return_value='trusted realm A.TEST')
    monkeypatch.setattr(trust_mod, 'kuipa_oddjob', oddjob)
    command = kuipa_command()
    # B holds the trust pending: no trusted domain object yet
    command.obj.get_dn.side_effect = errors.NotFound(reason='pending')
    ret = trust_mod.trust_add.execute_ipa(
        command, False, 'a.test', kuipa_confirm='01234567')
    oddjob.assert_called_once_with('kuipa_confirm_trust', 'a.test',
                                   '0123-4567')
    assert ret['verified']


def test_a_refused_confirmation_records_nothing(monkeypatch):
    monkeypatch.setattr(trust_mod, 'kuipa_oddjob', mock.Mock(
        side_effect=errors.ExecutionError(message='no pending trust')))
    establish = mock.Mock()
    monkeypatch.setattr(trust_mod.ipa_trust_kdb, 'establish_ipa_trust',
                        establish)
    with pytest.raises(errors.ExecutionError, match='no pending trust'):
        trust_mod.trust_add.execute_ipa(
            kuipa_command(), False, 'a.test', kuipa_confirm='0123-4567')
    establish.assert_not_called()


@pytest.mark.parametrize('options,direction', [
    ({}, 1),
    ({'outbound': True}, 2),
    ({'bidirectional': True}, 3),
])
def test_shared_secret_records_requested_local_direction(monkeypatch,
                                                         options, direction):
    establish = mock.Mock()
    monkeypatch.setattr(trust_mod.ipa_trust_kdb, 'establish_ipa_trust',
                        establish)
    verify = mock.Mock()
    monkeypatch.setattr(trust_mod.ipa_trust_kdb, 'verify_remote_ipa_level',
                        verify)
    command = SimpleNamespace(obj=mock.Mock(), api=mock.Mock(),
                              realm_server='ipa.b.test')
    trust_mod.trust_add.execute_ipa(
        command, False, 'b.test', trust_secret='secret', ca_chain='peer CA',
        **options)
    verify.assert_called_once_with('b.test', 'ipa.b.test', 'peer CA')
    assert establish.call_args.args[3] == direction


@pytest.mark.parametrize('level', [None, b'1', b'invalid'])
def test_shared_secret_rejects_bad_peer_level_before_write(
        monkeypatch, tmp_path, level):
    conn = mock.Mock()
    attrs = {'namingContexts': [b'dc=b,dc=test']}
    if level is not None:
        attrs['ipaDomainLevel'] = [level]
    conn.search_s.return_value = [('', attrs)]
    monkeypatch.setattr(trust_mod.ipa_trust_kdb.paths, 'IPA_CCACHES',
                        str(tmp_path))
    monkeypatch.setattr(trust_mod.ipa_trust_kdb.ipaldap, 'ldap_initialize',
                        mock.Mock(return_value=conn))
    establish = mock.Mock()
    monkeypatch.setattr(trust_mod.ipa_trust_kdb, 'establish_ipa_trust',
                        establish)
    command = SimpleNamespace(obj=mock.Mock(), api=mock.Mock(),
                              realm_server='ipa.b.test')
    with pytest.raises(errors.ValidationError):
        trust_mod.trust_add.execute_ipa(
            command, False, 'b.test', trust_secret='secret', ca_chain='peer CA')
    establish.assert_not_called()
    conn.unbind_s.assert_called_once()


def test_peer_level_uses_only_supplied_ca_and_checks_domain(
        monkeypatch, tmp_path):
    conn = mock.Mock()
    conn.search_s.return_value = [('', {
        'ipaDomainLevel': [b'2'], 'namingContexts': [b'dc=b,dc=test']})]
    monkeypatch.setattr(trust_mod.ipa_trust_kdb.paths, 'IPA_CCACHES',
                        str(tmp_path))

    def initialize(uri, cacertfile):
        assert uri == 'ldaps://ipa.b.test:636'
        assert open(cacertfile, encoding='ascii').read() == 'peer CA'
        return conn

    monkeypatch.setattr(trust_mod.ipa_trust_kdb.ipaldap, 'ldap_initialize',
                        initialize)
    trust_mod.ipa_trust_kdb.verify_remote_ipa_level(
        'b.test', 'ipa.b.test', 'peer CA')
    conn.simple_bind_s.assert_called_once_with('', '')
    conn.unbind_s.assert_called_once()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize('server,ca', [
    (None, 'peer CA'), ('ipa.b.test', None),
    ('ipa.attacker.test', 'peer CA'), ('ipa.b.test.attacker.test', 'peer CA'),
])
def test_shared_secret_requires_bound_server_and_ca(monkeypatch, server, ca):
    establish = mock.Mock()
    monkeypatch.setattr(trust_mod.ipa_trust_kdb, 'establish_ipa_trust',
                        establish)
    command = SimpleNamespace(obj=mock.Mock(), api=mock.Mock(),
                              realm_server=server)
    with pytest.raises(errors.ValidationError):
        trust_mod.trust_add.execute_ipa(
            command, False, 'b.test', trust_secret='secret', ca_chain=ca)
    establish.assert_not_called()


@pytest.mark.parametrize('failure', ['tls', 'domain'])
def test_shared_secret_rejects_tls_or_domain_mismatch_before_write(
        monkeypatch, tmp_path, failure):
    conn = mock.Mock()
    if failure == 'tls':
        conn.simple_bind_s.side_effect = ldap.SERVER_DOWN({'desc': 'TLS error'})
    else:
        conn.search_s.return_value = [('', {
            'ipaDomainLevel': [b'2'],
            'namingContexts': [b'dc=attacker,dc=test']})]
    monkeypatch.setattr(trust_mod.ipa_trust_kdb.paths, 'IPA_CCACHES',
                        str(tmp_path))
    monkeypatch.setattr(trust_mod.ipa_trust_kdb.ipaldap, 'ldap_initialize',
                        mock.Mock(return_value=conn))
    establish = mock.Mock()
    monkeypatch.setattr(trust_mod.ipa_trust_kdb, 'establish_ipa_trust',
                        establish)
    command = SimpleNamespace(obj=mock.Mock(), api=mock.Mock(),
                              realm_server='ipa.b.test')
    with pytest.raises((errors.ValidationError, errors.NetworkError)):
        trust_mod.trust_add.execute_ipa(
            command, False, 'b.test', trust_secret='secret', ca_chain='peer CA')
    establish.assert_not_called()


@pytest.mark.parametrize('direction', [1, 2, 3])
def test_ipa_partner_type_preserves_direction(direction):
    assert trust_mod.ipatrust_encode_type('ipa', direction) == 32 + direction


class TestTrustRemoteOddjob:
    REQUEST = {
        'action': 'info', 'domain': 'b.test', 'admin': 'admin',
        'password': 'admin-password', 'trust_secret': 'shared-secret',
    }

    def test_request_and_response_use_json(self, system_bus):
        bus, iface = system_bus
        iface.trust_remote.return_value = (
            0, '{"sid": "S-1-5-21-1", "ranges": [[1000, 2000]]}\n', '')
        assert trust_mod.run_trust_remote(self.REQUEST) == {
            'sid': 'S-1-5-21-1', 'ranges': [[1000, 2000]]}
        bus.get_object.assert_called_once_with('org.freeipa.server', '/')
        args, kwargs = iface.trust_remote.call_args
        assert len(args) == 1
        assert json.loads(args[0]) == self.REQUEST
        assert kwargs == {'timeout': trust_mod.ODDJOB_TIMEOUT}
        bus.close.assert_called_once_with()

    def test_process_failure_does_not_expose_request_secrets(self, system_bus):
        bus, iface = system_bus
        iface.trust_remote.return_value = (1, '', 'helper failed')
        with pytest.raises(errors.ExecutionError, match='helper failed') as exc:
            trust_mod.run_trust_remote(self.REQUEST)
        assert self.REQUEST['password'] not in str(exc.value)
        assert self.REQUEST['trust_secret'] not in str(exc.value)
        bus.close.assert_called_once_with()


class TestTrustRemoteHelper:
    def test_reads_json_from_stdin_and_writes_json(self, monkeypatch, capsys):
        request = {'password': 'admin-password', 'trust_secret': 'secret'}
        monkeypatch.setattr('sys.stdin',
                            io.StringIO(json.dumps(request) + '\n'))
        run = mock.Mock(return_value={'sid': 'S-1-5-21-1', 'ranges': []})
        monkeypatch.setattr(trust_remote, 'run', run)

        assert trust_remote.main() == 0
        run.assert_called_once_with(request)
        output = capsys.readouterr()
        assert json.loads(output.out) == {'sid': 'S-1-5-21-1', 'ranges': []}
        assert output.err == ''
        assert request['password'] not in output.out
        assert request['trust_secret'] not in output.out

    def test_errors_are_json_responses(self, monkeypatch, capsys):
        monkeypatch.setattr('sys.stdin', io.StringIO('{}\n'))
        monkeypatch.setattr(
            trust_remote, 'run',
            mock.Mock(side_effect=trust_remote.AuthenticationError('denied')))

        assert trust_remote.main() == 0
        output = capsys.readouterr()
        assert json.loads(output.out) == {
            'error': {'type': 'AuthenticationError', 'message': 'denied'}}
        assert output.err == ''


def test_trusted_domain_objects_of_every_type_live_in_cn_ad():
    env = SimpleNamespace(
        container_adtrusts=DN(('cn', 'ad'), ('cn', 'trusts')),
        basedn=DN('dc=ipa,dc=test'))
    expected = DN('cn=b.test,cn=ad,cn=trusts,dc=ipa,dc=test')
    for trust_type in ('ad', 'ipa'):
        assert trust_mod.make_trust_dn(
            env, trust_type, DN(('cn', 'b.test'))) == expected


class TestForgetKuipaPartner:
    DOMAINS = ('b.test', 'c.test')

    @pytest.fixture
    def api(self):
        env = SimpleNamespace(basedn=DN('dc=ipa,dc=test'))
        with mock.patch.object(trust_mod, 'api', SimpleNamespace(env=env)):
            yield

    @staticmethod
    def partner(domain):
        return json.dumps({'realm': domain.upper(), 'domain': domain,
                           'servers': ['ipa1.' + domain], 'anchors': []})

    def test_removes_only_the_deleted_trusts_partner(self, api):
        ldap = mock.Mock()
        entry = {'ipakutrustedrealm': [self.partner(d) for d in self.DOMAINS]}
        ldap.get_entry.return_value = entry
        trust_mod.forget_kuipa_partner(ldap, 'B.test')
        assert entry['ipakutrustedrealm'] == [self.partner('c.test')]
        ldap.update_entry.assert_called_once_with(entry)

    def test_keeps_values_it_cannot_read(self, api):
        ldap = mock.Mock()
        entry = {'ipakutrustedrealm': ['not json', self.partner('b.test')]}
        ldap.get_entry.return_value = entry
        trust_mod.forget_kuipa_partner(ldap, 'b.test')
        assert entry['ipakutrustedrealm'] == ['not json']

    def test_no_partner_no_write(self, api):
        ldap = mock.Mock()
        ldap.get_entry.return_value = {
            'ipakutrustedrealm': [self.partner('c.test')]}
        trust_mod.forget_kuipa_partner(ldap, 'b.test')
        ldap.update_entry.assert_not_called()

    def test_without_kuipa_there_is_nothing_to_do(self, api):
        ldap = mock.Mock()
        ldap.get_entry.side_effect = errors.NotFound(reason='no kuipa')
        trust_mod.forget_kuipa_partner(ldap, 'b.test')
        ldap.update_entry.assert_not_called()


class TestKuipaPartnerRanges:
    @pytest.fixture(autouse=True)
    def api(self):
        env = SimpleNamespace(basedn=DN('dc=ipa,dc=test'))
        with mock.patch.object(trust_mod, 'api', SimpleNamespace(env=env)):
            yield

    @staticmethod
    def ldap_with(*partners):
        ldap = mock.Mock()
        ldap.get_entry.return_value = {
            'ipakutrustedrealm': [json.dumps(p) for p in partners]}
        return ldap

    def test_the_ranges_of_the_partner_of_the_domain(self):
        ldap = self.ldap_with(
            {'realm': 'C.TEST', 'domain': 'c.test',
             'ranges': [{'base': 1, 'size': 2}]},
            {'realm': 'B.TEST', 'domain': 'b.test',
             'ranges': [{'base': 1000, 'size': 200000},
                        {'base': 300000, 'size': 5000}]})
        assert trust_mod.kuipa_partner_ranges(ldap, 'B.test') == [
            (1000, 200000), (300000, 5000)]

    def test_a_partner_without_ranges_has_none(self):
        ldap = self.ldap_with({'realm': 'B.TEST', 'domain': 'b.test'})
        assert trust_mod.kuipa_partner_ranges(ldap, 'b.test') == []

    def test_no_partner_or_no_kuipa_has_none(self):
        assert trust_mod.kuipa_partner_ranges(
            self.ldap_with(), 'b.test') == []
        ldap = mock.Mock()
        ldap.get_entry.side_effect = errors.NotFound(reason='no kuipa')
        assert trust_mod.kuipa_partner_ranges(ldap, 'b.test') == []

    def test_values_that_are_not_partners_are_skipped(self):
        ldap = mock.Mock()
        ldap.get_entry.return_value = {'ipakutrustedrealm': [
            'not json', json.dumps({'domain': 'b.test',
                                    'ranges': [{'base': 7, 'size': 8}]})]}
        assert trust_mod.kuipa_partner_ranges(ldap, 'b.test') == [(7, 8)]
