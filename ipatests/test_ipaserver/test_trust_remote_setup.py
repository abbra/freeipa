#
# Copyright (C) 2026 FreeIPA Contributors, see 'COPYING' for license.
#
"""Unit tests for configuring the remote IPA deployment's own half of
an IPA-to-IPA trust (ipaserver/plugins/trust.py
configure_remote_ipa_half).

When remote administrator credentials are given, the trust's remote
half (trust object, cross-realm principal and the ID range for our
domain) is created by running a local-only trust_add on the remote
deployment's own IPA API, authenticated as the given administrator. The
call is made by ipaserver.trust_remote, a process of its own, which these
tests replace.
"""
from __future__ import absolute_import

from contextlib import nullcontext
import datetime
import json
from types import SimpleNamespace
from unittest import mock

import pytest
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ipaclient.frontend import MethodOverride
from ipaclient.plugins import trust as client_trust
from ipalib import cli, errors
from ipalib.parameters import File, Str

from ipaserver import trust_remote
from ipaserver.plugins import trust as trust_mod


def _make_ca_pem(common_name):
    """A throwaway self-signed CA certificate in PEM form."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = cx509.Name([
        cx509.NameAttribute(cx509.NameOID.COMMON_NAME, common_name)
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        cx509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(
            now - datetime.timedelta(days=1))
        .not_valid_after(
            now + datetime.timedelta(days=365))
        .add_extension(
            cx509.BasicConstraints(ca=True, path_length=None),
            critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


SID_A = 'S-1-5-21-4-5-6'
SID_B = 'S-1-5-21-1-2-3'
RANGES_A = [(1000, 200000), (300000, 5000)]
RANGES_B = [(900000, 200000)]


@pytest.fixture(autouse=True)
def local_ca(monkeypatch, tmp_path):
    ca = tmp_path / 'local-ca.pem'
    ca.write_text('local CA', encoding='ascii')
    monkeypatch.setattr(trust_mod.paths, 'CA_CRT', str(ca))


class FakeRemote:
    """ipaserver.trust_remote: records the requests, answers `info`"""
    def __init__(self, sid=SID_B, ranges=RANGES_B):
        self.sid = sid
        self.ranges = ranges
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if request['action'] in ('info', 'establish'):
            return {'sid': self.sid, 'ranges': [list(r) for r in self.ranges],
                    'domain_level': 2}
        return {}

    @property
    def actions(self):
        return [r['action'] for r in self.requests]


def configure(remote, ca_chain=None, local_half=None,
              local_sid=None, bidirectional=True, local_ranges=(), otp=None):
    with mock.patch.object(trust_mod, 'run_trust_remote', remote):
        return trust_mod.configure_remote_ipa_half(
            'b.example.test', 'b-server.example.test', 'admin', 'password',
            'ipa.test', 'server.ipa.test', 'shared-secret', bidirectional,
            ca_chain, local_half=local_half, local_sid=local_sid,
            local_ranges=local_ranges, otp=otp)


@pytest.fixture
def chain_pem():
    return _make_ca_pem('B Example Test IPA CA').decode('ascii')


class TestOtpOptions:
    @pytest.mark.parametrize('change', [
        {'realm_admin': None}, {'realm_passwd': None}, {'otp': ''},
        {'trust_type': 'ad'}, {'trust_secret': 'secret'},
        {'kuipa_invitation': 'invitation'}, {'outbound': True},
        {'trusted_sid': SID_B}, {'trusted_ranges': ['1000:200000']},
    ])
    def test_incompatible_options_are_rejected(self, monkeypatch, change):
        monkeypatch.setattr(trust_mod, '_murmur_installed', True)
        command = SimpleNamespace(api=SimpleNamespace(
            env=SimpleNamespace(domain='ipa.test')))
        options = dict(otp='123456', realm_admin='admin',
                       realm_passwd='password', trust_type='ipa',
                       ca_chain='not relevant')
        options.update(change)
        with pytest.raises(errors.ValidationError):
            trust_mod.trust_add.validate_options(command, 'b.test', **options)

    def test_verified_ca_is_required_before_discovery(self, monkeypatch):
        monkeypatch.setattr(trust_mod, '_murmur_installed', True)
        probe = mock.Mock()
        monkeypatch.setattr(trust_mod.ipa_trust_kdb, 'probe_remote_realm',
                            probe)
        prepare_ca = mock.Mock()
        remote = mock.Mock()
        monkeypatch.setattr(trust_mod, '_prepare_remote_ca', prepare_ca)
        monkeypatch.setattr(trust_mod, 'run_trust_remote', remote)
        command = SimpleNamespace(api=SimpleNamespace(
            env=SimpleNamespace(domain='ipa.test')))
        with pytest.raises(errors.ValidationError, match='trusted remote CA'):
            trust_mod.trust_add.validate_options(
                command, 'b.test', otp='123456', realm_admin='admin',
                realm_passwd='password')
        probe.assert_not_called()
        prepare_ca.assert_not_called()
        remote.assert_not_called()

    def test_later_local_failure_reports_remote_cleanup(self):
        from ipalib.request import context

        def fail(*args, **kwargs):
            context.otp_trust_remote = ('b.test', 'ipa.test')
            raise RuntimeError('range creation failed')

        command = SimpleNamespace(_execute=fail)
        with pytest.raises(errors.ExecutionError,
                           match='range creation failed') as exc:
            trust_mod.trust_add.execute(command, 'b.test', otp='123456')
        assert 'ipa trust-del ipa.test' in str(exc.value)
        assert not hasattr(context, 'otp_trust_remote')


class TestClientCaChain:
    def test_cli_loads_ca_file_before_sending(self, monkeypatch, tmp_path,
                                              chain_pem):
        original = next(
            option for option in trust_mod.trust_add.takes_options
            if getattr(option, 'name', None) == 'ca_chain')
        assert type(original) is Str
        monkeypatch.setattr(
            MethodOverride, 'get_options', lambda self: [original])
        override = object.__new__(client_trust.trust_add)
        options = list(override.get_options())
        assert isinstance(options[0], File)
        path = tmp_path / 'chain.pem'
        path.write_text(chain_pem, encoding='ascii')
        command = SimpleNamespace(params=lambda: options)
        loader = SimpleNamespace(Backend=SimpleNamespace(
            textui=SimpleNamespace(decode=lambda value: value)))
        kw = {'ca_chain': str(path)}
        cli.cli.load_files(loader, command, kw)
        options[0].validate(kw['ca_chain'])
        assert kw['ca_chain'] == chain_pem
        original.validate(kw['ca_chain'])
        assert original(kw['ca_chain']) == chain_pem

    def test_cli_rejects_unreadable_ca_file(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            MethodOverride, 'get_options',
            lambda self: [Str('ca_chain?', cli_name='ca_chain')])
        override = object.__new__(client_trust.trust_add)
        command = SimpleNamespace(params=lambda: list(override.get_options()))
        with pytest.raises(errors.ValidationError):
            cli.cli.load_files(None, command, {
                'ca_chain': str(tmp_path / 'missing.pem')})


class TestConfigureRemoteIpaHalf:
    def test_otp_establishes_remote_once_before_local(self, chain_pem):
        remote = FakeRemote()
        local_half = mock.Mock(side_effect=lambda *args: (
            remote.actions == ['establish'] or pytest.fail('wrong order')))
        configure(remote, chain_pem, local_half=local_half, otp='123456',
                  local_sid=SID_A, local_ranges=RANGES_A)
        assert len(remote.requests) == 1
        request = remote.requests[0]
        assert request['action'] == 'establish'
        assert request['cacert'] == chain_pem
        assert request['otp'] == '123456'
        assert request['trusted_sid'] == SID_A
        assert request['trusted_ranges'] == ['1000:200000', '300000:5000']
        local_half.assert_called_once_with(SID_B, RANGES_B)

    def test_otp_local_failure_reports_remote_cleanup(self, chain_pem):
        remote = FakeRemote()
        local_half = mock.Mock(side_effect=RuntimeError('local failure'))
        with pytest.raises(errors.ExecutionError) as exc:
            configure(remote, chain_pem, local_half=local_half, otp='123456')
        assert 'local failure' in str(exc.value)
        assert 'ipa trust-show ipa.test' in str(exc.value)
        assert 'ipa trust-del ipa.test' in str(exc.value)
        assert remote.actions == ['establish']

    def test_otp_remote_failure_does_not_create_local_half(self, chain_pem):
        remote = mock.Mock(side_effect=errors.ExecutionError(message='failed'))
        local_half = mock.Mock()
        with pytest.raises(errors.ExecutionError, match='failed') as exc:
            configure(remote, chain_pem, local_half=local_half, otp='123456')
        assert 'ipa trust-show ipa.test' in str(exc.value)
        assert 'ipa trust-del ipa.test' in str(exc.value)
        remote.assert_called_once()
        local_half.assert_not_called()

    def test_the_remote_trust_add_has_the_matching_secret(self, chain_pem):
        remote = FakeRemote()
        configure(remote, chain_pem, bidirectional=True)

        assert len(remote.requests) == 1
        request = remote.requests[0]
        assert request['action'] == 'trust_add'
        assert request['domain'] == 'b.example.test'
        assert request['server'] == request['api_server'] == (
            'b-server.example.test')
        assert (request['admin'], request['password']) == (
            'admin', 'password')
        assert request['local_domain'] == 'ipa.test'
        assert request['local_server'] == 'server.ipa.test'
        assert request['local_ca_chain'] == 'local CA'
        assert request['trust_secret'] == 'shared-secret'
        assert request['bidirectional'] is True

    def test_without_a_server_the_ldap_srv_record_names_one(self, chain_pem):
        remote = FakeRemote()
        srv = mock.Mock(target='master2.b.example.test.')
        with mock.patch.object(trust_mod, 'query_srv',
                               return_value=[srv]) as query, \
             mock.patch.object(trust_mod, 'run_trust_remote', remote):
            trust_mod.configure_remote_ipa_half(
                'b.example.test', None, 'admin', 'password', 'ipa.test',
                'server.ipa.test', 'shared-secret', True, chain_pem)
        query.assert_called_once_with('_ldap._tcp.b.example.test')
        assert len(remote.requests) == 1
        request = remote.requests[0]
        # the KDC is left to Kerberos, the API is on the server found
        assert request['server'] is None
        assert request['api_server'] == 'master2.b.example.test'

    def test_one_way_is_passed_on(self, chain_pem):
        remote = FakeRemote()
        configure(remote, chain_pem, bidirectional=False)
        assert remote.requests[0]['bidirectional'] is False

    @pytest.mark.parametrize('two_way,existing', [(False, 3), (True, 2)])
    def test_remote_direction_change_is_rejected_before_local_write(
            self, chain_pem, two_way, existing):
        remote = mock.Mock(return_value={
            'sid': SID_B, 'ranges': RANGES_B, 'direction': existing})
        local_half = mock.Mock()
        with pytest.raises(errors.ValidationError, match='Delete the existing'):
            configure(remote, chain_pem, local_half=local_half,
                      bidirectional=two_way)
        local_half.assert_not_called()
        assert remote.call_count == 1

    @pytest.mark.parametrize('two_way', [False, True])
    def test_remote_api_receives_inverse_direction(self, monkeypatch, two_way):
        from ipalib import kinit, rpc
        from ipalib.request import context
        from ipapython import ipautil

        client = mock.Mock()
        client.forward.side_effect = (
            lambda command, *args, **kwargs:
            {'result': 2} if command == 'domainlevel_get' else {})
        local_api = mock.Mock()
        local_api.isdone.return_value = True
        monkeypatch.setattr('ipalib.api', local_api)
        monkeypatch.setattr('ipalib.create_api', mock.Mock())
        monkeypatch.setattr(rpc, 'jsonclient', mock.Mock(return_value=client))
        monkeypatch.setattr(kinit, 'kinit_password', mock.Mock())
        monkeypatch.setattr(ipautil, 'private_ccache', nullcontext)
        monkeypatch.setattr(trust_remote, '_chain_file',
                            lambda pem: nullcontext('ca.pem'))
        monkeypatch.setattr(trust_remote, '_krb5_overlay',
                            lambda domain, server: 'overlay')
        monkeypatch.setattr(trust_remote.os, 'remove', mock.Mock())
        monkeypatch.setattr(context, 'cert_verifier', None, raising=False)
        request = dict(
            action='trust_add', domain='b.test', admin='admin',
            password='password', cacert='ca', local_domain='a.test',
            local_server='a.test', local_ca_chain='local CA',
            trust_secret='secret', bidirectional=two_way)
        trust_remote.run(request)
        kwargs = client.forward.call_args.kwargs
        assert kwargs['ca_chain'] == 'local CA'
        assert kwargs['bidirectional'] is two_way
        assert kwargs.get('outbound', False) is not two_way

    def test_the_given_chain_is_the_anchor_as_it_is(self, chain_pem):
        remote = FakeRemote()
        with mock.patch.object(
                trust_mod, '_fetch_remote_ipa_ca_chain') as fetch:
            imported = configure(remote, chain_pem)
        assert remote.requests[0]['cacert'] == chain_pem
        fetch.assert_not_called()
        assert imported == []

    @pytest.mark.parametrize('bad_ca', [
        '', 'not a certificate',
        '-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n',
    ])
    def test_invalid_supplied_chain_is_rejected(self, bad_ca):
        remote = FakeRemote()
        with mock.patch.object(
                trust_mod, '_fetch_remote_ipa_ca_chain') as fetch:
            with pytest.raises(errors.ValidationError):
                configure(remote, bad_ca)
        fetch.assert_not_called()
        assert remote.requests == []

    def test_server_does_not_read_a_supplied_path(self, tmp_path, chain_pem):
        path = tmp_path / 'chain.pem'
        path.write_text(chain_pem, encoding='ascii')
        remote = FakeRemote()
        with pytest.raises(errors.ValidationError):
            configure(remote, str(path))
        assert remote.requests == []

    def test_without_one_the_chain_is_fetched_and_imported(self):
        remote = FakeRemote()
        pem = _make_ca_pem('B Example Test IPA CA')

        with mock.patch.object(trust_mod, '_fetch_remote_ipa_ca_chain',
                               return_value=pem) as fetch, \
             mock.patch.object(trust_mod, 'api') as fake_api, \
             mock.patch.object(trust_mod.certstore,
                               'put_ca_cert') as put:
            imported = configure(remote)
        fetch.assert_called_once_with('b-server.example.test')
        # the chain the remote API is anchored on is the one fetched ...
        assert remote.requests[0]['cacert'] == pem.decode('ascii')
        # ... trusted here, under the name of the remote realm, and
        # reported
        assert len(imported) == 1
        args, kwargs = put.call_args
        assert args[0] is fake_api.Backend.ldap2
        assert args[3] == 'B.EXAMPLE.TEST IPA CA 0'
        assert kwargs['trusted'] is True

    def test_a_chain_that_cannot_be_fetched_stops_everything(self):
        remote = FakeRemote()
        with mock.patch.object(trust_mod, '_fetch_remote_ipa_ca_chain',
                               return_value=None):
            with pytest.raises(errors.NetworkError):
                configure(remote)
        assert remote.requests == []

    def test_a_chain_that_is_not_one_is_refused(self):
        remote = FakeRemote()
        with mock.patch.object(trust_mod, '_fetch_remote_ipa_ca_chain',
                               return_value=b'not a certificate'):
            with pytest.raises(errors.ValidationError):
                configure(remote)
        assert remote.requests == []


class TestSidsAndRangesOfTheTwoHalves:
    """The KDC of each deployment checks the PAC of a cross-realm ticket
    against the SID of the other domain, and the users of a domain keep the
    IDs they have, so each half is given the SID and the POSIX ID ranges of
    the other."""

    def test_the_local_half_gets_what_the_remote_has_and_the_remote_ours(
            self, chain_pem):
        remote = FakeRemote()
        local_half = mock.Mock()
        configure(remote, chain_pem, local_half, SID_A,
                  local_ranges=RANGES_A)
        local_half.assert_called_once_with(SID_B, RANGES_B)
        assert remote.actions == ['info', 'trust_add']
        assert remote.requests[1]['trusted_sid'] == SID_A
        assert remote.requests[1]['trusted_ranges'] == [
            '1000:200000', '300000:5000']

    def test_the_local_half_is_set_before_the_remote_one(self, chain_pem):
        remote = FakeRemote()
        order = []
        original = remote.__call__

        def record(request):
            order.append(request['action'])
            return original(request)

        configure(record, chain_pem,
                  lambda sid, ranges: order.append('local'), SID_A)
        assert order == ['info', 'local', 'trust_add']

    def test_a_remote_without_a_sid_is_refused_before_anything_is_set(
            self, chain_pem):
        remote = FakeRemote(sid=None)
        local_half = mock.Mock()
        with pytest.raises(errors.ValidationError, match='adtrust'):
            configure(remote, chain_pem, local_half, SID_A)
        local_half.assert_not_called()
        assert remote.actions == ['info']

    def test_nothing_local_to_tell_asks_nothing_more_of_the_remote(
            self, chain_pem):
        remote = FakeRemote()
        configure(remote, chain_pem, mock.Mock(), None)
        assert remote.requests[1]['trusted_sid'] is None
        assert remote.requests[1]['trusted_ranges'] == []


class TestIdRanges:
    @pytest.mark.parametrize('text,expected', [
        ('1000:200000', (1000, 200000)),
        ('1:1', (1, 1)),
        ('4294967294:1', (4294967294, 1)),
    ])
    def test_a_range_is_base_and_size(self, text, expected):
        assert trust_mod.parse_id_range(text) == expected

    @pytest.mark.parametrize('text', [
        '1000', '1000:', ':5', 'a:b', '0:10', '10:0', '-1:5',
        # the last POSIX ID is 2^32 - 2
        '4294967294:2', '4294967295:1', '1000:200000:3', ' 1000:5'])
    def test_what_is_not_one_is_refused(self, text):
        with pytest.raises(errors.ValidationError):
            trust_mod.parse_id_range(text)

    def test_local_ranges_are_those_of_type_ipa_local_by_first_id(self):
        idrange_find = mock.Mock(return_value={'result': [
            {'ipabaseid': ['300000'], 'ipaidrangesize': ['5000']},
            {'ipabaseid': [1000], 'ipaidrangesize': [200000]}]})
        assert trust_mod.local_id_ranges(idrange_find) == RANGES_A
        idrange_find.assert_called_once_with(
            iparangetype='ipa-local', sizelimit=0)

    def test_every_range_of_the_domain_is_added_with_its_sid(self):
        api = mock.MagicMock()
        trust_mod.add_trusted_ipa_ranges(
            api, 'B.TEST_id_range', SID_B, RANGES_A)
        calls = api.Command['idrange_add'].call_args_list
        assert [c.args[0] for c in calls] == [
            'B.TEST_id_range', 'B.TEST_id_range_2']
        assert [(c.kwargs['ipabaseid'], c.kwargs['ipaidrangesize'])
                for c in calls] == RANGES_A
        assert all(c.kwargs['iparangetype'] == 'ipa-ad-trust-posix'
                   and c.kwargs['ipanttrusteddomainsid'] == SID_B
                   for c in calls)


class TestRunTrustRemote:
    REQUEST = {'action': 'info', 'domain': 'b.test', 'admin': 'admin',
               'password': 'hunter2', 'trust_secret': 'shared-secret'}

    @pytest.fixture
    def oddjob(self):
        with mock.patch.object(trust_mod, 'oddjob_call') as oddjob:
            yield oddjob

    def test_the_request_goes_to_the_server_oddjob(self, oddjob):
        oddjob.return_value = '{"sid": "S-1-5-21-1-2-3"}'
        assert trust_mod.run_trust_remote(self.REQUEST) == {
            'sid': 'S-1-5-21-1-2-3'}
        service, method, request = oddjob.call_args.args
        assert (service, method) == ('org.freeipa.server', 'trust_remote')
        assert json.loads(request) == self.REQUEST

    def test_a_failed_login_is_a_validation_error_naming_the_admin(
            self, oddjob):
        oddjob.return_value = (
            '{"error": {"type": "AuthenticationError", '
            '"message": "Preauthentication failed"}}')
        with pytest.raises(errors.ValidationError, match='admin'):
            trust_mod.run_trust_remote(self.REQUEST)

    def test_any_other_failure_is_reported_with_its_type(self, oddjob):
        oddjob.return_value = (
            '{"error": {"type": "NetworkError", "message": "no route"}}')
        with pytest.raises(errors.ExecutionError, match='NetworkError'):
            trust_mod.run_trust_remote(self.REQUEST)

    def test_an_answer_that_is_not_json_is_an_execution_error(self, oddjob):
        oddjob.return_value = 'Traceback (most recent call'
        with pytest.raises(errors.ExecutionError):
            trust_mod.run_trust_remote(self.REQUEST)
