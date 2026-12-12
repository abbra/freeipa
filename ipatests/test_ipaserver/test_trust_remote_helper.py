# Copyright (C) 2026 FreeIPA Contributors, see 'COPYING' for license.
"""Tests for one-shot OTP remote trust establishment."""

import io
import json
import os
from pathlib import Path
from unittest import mock

import pytest

from ipalib import errors, kinit, rpc
from ipalib.request import context
from ipaserver import trust_remote


@pytest.fixture
def remote(monkeypatch, tmp_path):
    monkeypatch.setattr('tempfile.tempdir', str(tmp_path))
    monkeypatch.delenv('KRB5CCNAME', raising=False)
    monkeypatch.delenv('KRB5_CONFIG', raising=False)
    monkeypatch.setattr(context, 'cert_verifier', None, raising=False)
    local_api = mock.Mock()
    local_api.isdone.return_value = True
    monkeypatch.setattr('ipalib.api', local_api)
    monkeypatch.setattr('ipalib.create_api', mock.Mock())
    client = mock.Mock()
    monkeypatch.setattr(rpc, 'jsonclient', mock.Mock(return_value=client))
    armor = mock.Mock()
    password = mock.Mock()
    monkeypatch.setattr(kinit, 'kinit_armor', armor)
    monkeypatch.setattr(kinit, 'kinit_password', password)
    request = dict(action='establish', domain='remote.test', server=None,
                   api_server='ipa.remote.test', admin='admin',
                   password='password', otp='123456', cacert='remote CA',
                   local_domain='local.test', local_server='ipa.local.test',
                   local_ca_chain='local CA', trust_secret='shared-secret',
                   bidirectional=False,
                   trusted_sid='S-1-5-21-1-2-3',
                   trusted_ranges=['1000:2000'])
    return request, client, armor, password


def responses(direction=None, sid='S-1-5-21-4-5-6'):
    def forward(command, *args, **kwargs):
        if command == 'domainlevel_get':
            return {'result': 2}
        if command == 'trust_show':
            if direction is None:
                raise errors.NotFound(reason='not found')
            return {'result': {'ipanttrustdirection': [str(direction)]}}
        if command == 'trustconfig_show':
            return {'result': {'ipantsecurityidentifier': [sid] if sid else []}}
        if command == 'idrange_find':
            return {'result': [{'ipabaseid': ['10000'],
                                'ipaidrangesize': ['2000']}]}
        return {}
    return forward


def test_establish_authenticates_once_and_writes_after_metadata(
        remote, tmp_path):
    request, client, armor, password = remote
    client.forward.side_effect = responses(direction=2)

    def acquire_armor(path, pkinit_anchors):
        anchor = Path(pkinit_anchors[0]).read_text(encoding='ascii')
        assert anchor == 'remote CA'
        config = os.environ['KRB5_CONFIG'].split(':')[0]
        assert 'default_realm = REMOTE.TEST' in Path(config).read_text(
            encoding='utf-8')
        Path(path).touch()

    armor.side_effect = acquire_armor
    password.side_effect = lambda *args, **kwargs: Path(
        kwargs['ccache_name']).touch()
    result = trust_remote.run(request)
    armor.assert_called_once()
    password.assert_called_once_with(
        'admin@REMOTE.TEST', 'password123456',
        ccache_name=mock.ANY, armor_ccache_name=armor.call_args.args[0])
    assert password.call_args.kwargs['ccache_name'] != armor.call_args.args[0]
    assert result == {'sid': 'S-1-5-21-4-5-6',
                      'ranges': [[10000, 2000]], 'direction': 2,
                      'domain_level': 2}
    assert [c.args[0] for c in client.forward.call_args_list] == [
        'domainlevel_get', 'trust_show', 'trustconfig_show', 'idrange_find',
        'trust_add']
    options = client.forward.call_args.kwargs
    assert options['outbound'] is True
    assert options['ca_chain'] == 'local CA'
    assert options['realm_server'] == 'ipa.local.test'
    assert options['trusted_sid'] == request['trusted_sid']
    assert options['trusted_ranges'] == request['trusted_ranges']
    client.disconnect.assert_called_once()
    assert list(tmp_path.iterdir()) == []
    assert 'KRB5CCNAME' not in os.environ


def test_bidirectional_establish_uses_matching_direction(remote):
    request, client = remote[:2]
    request['bidirectional'] = True
    client.forward.side_effect = responses(direction=3)
    assert trust_remote.run(request)['direction'] == 3
    assert client.forward.call_args.kwargs['bidirectional'] is True
    assert 'outbound' not in client.forward.call_args.kwargs


@pytest.mark.parametrize('action', ['info', 'trust_add', 'establish'])
@pytest.mark.parametrize('level', [None, 1])
def test_remote_level_rejected_before_trust_write(remote, action, level):
    request, client = remote[:2]
    request['action'] = action
    client.forward.return_value = {'result': level}
    with pytest.raises(trust_remote.RemoteValidationError,
                       match='domain level'):
        trust_remote.run(request)
    client.forward.assert_called_once_with('domainlevel_get')
    client.disconnect.assert_called_once()


@pytest.mark.parametrize('direction,sid,bidirectional,message', [
    (3, 'S-1-5-21-4-5-6', False, 'direction'),
    (2, 'S-1-5-21-4-5-6', True, 'direction'),
    (None, None, False, 'no domain SID'),
])
def test_establish_rejects_metadata_before_remote_write(
        remote, direction, sid, bidirectional, message):
    request, client = remote[:2]
    request['bidirectional'] = bidirectional
    client.forward.side_effect = responses(direction, sid)
    with pytest.raises(trust_remote.RemoteValidationError, match=message):
        trust_remote.run(request)
    assert all(c.args[0] != 'trust_add' for c in client.forward.call_args_list)
    client.disconnect.assert_called_once()


def test_armor_failure_is_safe_and_cleans_up(remote, tmp_path):
    request, client, armor, password = remote
    armor.side_effect = RuntimeError('password123456 shared-secret')
    with pytest.raises(trust_remote.AuthenticationError) as exc:
        trust_remote.run(request)
    message = str(exc.value).lower().replace('password and otp', '')
    assert 'password' not in message
    assert '123456' not in str(exc.value)
    password.assert_not_called()
    client.connect.assert_not_called()
    assert list(tmp_path.iterdir()) == []


def test_main_redacts_remote_error_secrets(remote, monkeypatch):
    request = remote[0]
    monkeypatch.setattr(trust_remote, 'run', mock.Mock(
        side_effect=ValueError('password123456 shared-secret')))
    monkeypatch.setattr('sys.stdin', io.StringIO(json.dumps(request)))
    stdout = io.StringIO()
    monkeypatch.setattr('sys.stdout', stdout)
    trust_remote.main()
    message = json.loads(stdout.getvalue())['error']['message']
    assert 'password' not in message
    assert '123456' not in message
    assert 'shared-secret' not in message
