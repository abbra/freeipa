# Copyright (C) 2026 FreeIPA Contributors, see 'COPYING' for license

from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from ipalib import errors, x509
from ipapython.dn import DN
from ipaserver.install import (
    akamuinstance, cainstance, installutils, ipa_akamu_install)


def _make_install_tool(monkeypatch, installed=False, conf_present=False,
                       ca_installed=True, ipa_configured=True):
    ipa_akamu_install.AkamuInstall.make_parser()
    monkeypatch.setattr(ipa_akamu_install, 'is_ipa_configured',
                        lambda: ipa_configured)
    monkeypatch.setattr(ipa_akamu_install.cainstance,
                        'is_ca_installed_locally', lambda: ca_installed)
    monkeypatch.setattr(ipa_akamu_install.sysupgrade, 'get_upgrade_state',
                        lambda *args: installed)
    monkeypatch.setattr(ipa_akamu_install.os.path, 'isfile',
                        lambda path: conf_present)
    monkeypatch.setattr(ipa_akamu_install, 'api', SimpleNamespace(
        env=SimpleNamespace(host='server.example.test',
                            realm='EXAMPLE.TEST',
                            domain='example.test'),
        Backend=SimpleNamespace(ldap2=SimpleNamespace())))
    monkeypatch.setattr(ipa_akamu_install.installutils,
                        'find_subject_base', lambda: 'O=Custom')
    monkeypatch.setattr(ipa_akamu_install.installutils,
                        'lookup_ca_subject', lambda api, base: 'CN=My CA')
    return ipa_akamu_install.AkamuInstall(SimpleNamespace(), [])


def test_install_refuses_when_ipa_not_configured(monkeypatch):
    tool = _make_install_tool(monkeypatch, ipa_configured=False)
    assert tool.run() == 2


def test_install_refuses_when_ca_not_installed(monkeypatch):
    tool = _make_install_tool(monkeypatch, ca_installed=False)
    assert tool.run() == 3


def test_install_refuses_when_already_installed(monkeypatch):
    tool = _make_install_tool(monkeypatch, installed=True)
    assert tool.run() == 4


def test_install_refuses_when_config_present(monkeypatch):
    tool = _make_install_tool(monkeypatch, conf_present=True)
    assert tool.run() == 4


def test_install_calls_install_instance(monkeypatch):
    tool = _make_install_tool(monkeypatch)
    fake_ca = SimpleNamespace()
    fake_akamu = SimpleNamespace()
    with patch.object(ipa_akamu_install.cainstance, 'CAInstance',
                      return_value=fake_ca), \
            patch.object(ipa_akamu_install.akamuinstance, 'AkamuInstance',
                         return_value=fake_akamu) as akamu_cls, \
            patch.object(ipa_akamu_install.api, 'bootstrap', create=True), \
            patch.object(ipa_akamu_install.api, 'finalize', create=True), \
            patch.object(ipa_akamu_install.sysrestore, 'FileStore',
                         return_value=SimpleNamespace()), \
            patch.object(ipa_akamu_install.api.Backend.ldap2, 'connect',
                         create=True), \
            patch.object(ipa_akamu_install.service,
                         'sync_services_state') as sync, \
            patch.object(fake_akamu, 'install_instance', create=True) as install:
        assert tool.run() == 0
        akamu_cls.assert_called_once()
        install.assert_called_once_with(fake_ca)
        sync.assert_called_once_with('server.example.test')
    assert fake_ca.subject_base == 'O=Custom'
    assert fake_ca.ca_subject == 'CN=My CA'


@pytest.mark.parametrize('servers, renewal_master, expected', [
    (set(), True, 'request'),
    ({'server.example.test'}, True, 'request'),
    ({'other.example.test'}, True, 'import'),
    ({'other.example.test'}, False, 'import'),
    (set(), False, 'error'),
])
def test_ra_certificate_source(monkeypatch, servers, renewal_master,
                               expected):
    monkeypatch.setattr(akamuinstance, 'api', SimpleNamespace(
        env=SimpleNamespace(host='server.example.test',
                            realm='EXAMPLE.TEST',
                            domain='example.test'),
        Backend=SimpleNamespace(ldap2=None)))
    monkeypatch.setattr(akamuinstance.os.path, 'isfile', lambda path: False)
    monkeypatch.setattr(akamuinstance, 'find_akamu_servers',
                        lambda conn: servers)
    monkeypatch.setattr(akamuinstance.kuipadinstance, 'fetch_key', Mock())
    done = []
    monkeypatch.setattr(akamuinstance, 'request_ra_certificate',
                        lambda ca: done.append('request'))
    monkeypatch.setattr(akamuinstance, 'import_ra_key',
                        lambda value: done.append('import'))
    instance = akamuinstance.AkamuInstance()
    monkeypatch.setattr(instance, 'configure_instance', Mock())
    ca = SimpleNamespace(is_renewal_master=lambda: renewal_master)
    if expected == 'error':
        with pytest.raises(RuntimeError):
            instance.install_instance(ca)
        instance.configure_instance.assert_not_called()
    else:
        instance.install_instance(ca)
        assert done == [expected]


def test_find_akamu_servers(monkeypatch):
    monkeypatch.setattr(akamuinstance, 'api', SimpleNamespace(
        env=SimpleNamespace(container_masters=DN('cn=masters'),
                            basedn=DN('dc=test'))))
    conn = Mock()
    conn.get_entries.return_value = [
        SimpleNamespace(dn=DN('cn=AKAMU,cn=A.example.test,cn=masters,dc=test'))
    ]
    assert akamuinstance.find_akamu_servers(conn) == {'a.example.test'}
    conn.get_entries.side_effect = errors.EmptyResult(reason='')
    assert akamuinstance.find_akamu_servers(conn) == set()


def test_ra_agent_left_by_removed_installation(monkeypatch):
    conn = Mock()
    conn.make_entry.side_effect = lambda dn, **attrs: attrs
    conn.add_entry.side_effect = errors.DuplicateEntry()
    conn.add_entry_to_group.side_effect = errors.AlreadyGroupMember()
    stale = {'userCertificate': ['old'], 'description': ['2;1;old;old']}
    conn.get_entry.return_value = stale
    monkeypatch.setattr(akamuinstance, 'api', SimpleNamespace(
        Backend=SimpleNamespace(ldap2=conn)))
    ca = SimpleNamespace(basedn=DN('o=ipaca'), subject_base=DN('O=Custom'),
                         ca_subject='CN=My CA')
    cert = Mock(spec=x509.IPACertificate, serial_number=7)

    # pylint: disable-next=protected-access
    akamuinstance._create_akamu_ra_agent(ca, cert)

    assert stale['userCertificate'] == [cert]
    assert stale['description'] == ['2;7;CN=My CA;CN=Akamu RA,O=Custom']
    conn.update_entry.assert_called_once_with(stale)
    assert conn.add_entry_to_group.call_count == 2


def test_ra_certificate_is_shared_on_renewal():
    base = DN('O=Custom')
    subject = DN(('CN', akamuinstance.AKAMU_RA_SUBJECT_CN), base)
    nickname = cainstance.get_ca_renewal_nickname(base, 'CN=My CA', subject)
    assert nickname == 'akamuRACert'
    nicknames = installutils.get_nickname_by_subject_dn(base, 'CN=My CA')
    assert list(nicknames.values()).count(nickname) == 1


def test_upgrade_is_refresh_only_when_never_installed(monkeypatch):
    monkeypatch.setattr(akamuinstance.sysupgrade, 'get_upgrade_state',
                        lambda *args: False)
    monkeypatch.setattr(akamuinstance, 'api', SimpleNamespace(
        env=SimpleNamespace(host='server.example.test',
                            realm='EXAMPLE.TEST',
                            domain='example.test')))
    ca = SimpleNamespace(is_configured=lambda: True)
    instance = akamuinstance.AkamuInstance()
    configure = Mock()
    monkeypatch.setattr(instance, 'configure_instance', configure)
    monkeypatch.setattr(instance, 'install_instance', Mock())
    monkeypatch.setattr(instance, '_configure_akamu', Mock())
    monkeypatch.setattr(instance, 'restart', Mock())
    instance.upgrade_instance(ca=ca)
    configure.assert_not_called()
    instance.install_instance.assert_not_called()
    instance.restart.assert_not_called()


def test_upgrade_reinstalls_when_config_missing(monkeypatch):
    monkeypatch.setattr(akamuinstance.sysupgrade, 'get_upgrade_state',
                        lambda *args: True)
    monkeypatch.setattr(akamuinstance, 'api', SimpleNamespace(
        env=SimpleNamespace(host='server.example.test',
                            realm='EXAMPLE.TEST',
                            domain='example.test')))
    monkeypatch.setattr(akamuinstance.os.path, 'isfile', lambda path: False)
    ca = SimpleNamespace(is_configured=lambda: True)
    instance = akamuinstance.AkamuInstance()
    install = Mock()
    monkeypatch.setattr(instance, 'install_instance', install)
    monkeypatch.setattr(instance, '_configure_akamu', Mock())
    monkeypatch.setattr(instance, 'restart', Mock())
    instance.upgrade_instance(ca=ca)
    install.assert_called_once_with(ca)


def test_upgrade_refreshes_when_installed(monkeypatch):
    monkeypatch.setattr(akamuinstance.sysupgrade, 'get_upgrade_state',
                        lambda *args: True)
    monkeypatch.setattr(akamuinstance, 'api', SimpleNamespace(
        env=SimpleNamespace(host='server.example.test',
                            realm='EXAMPLE.TEST',
                            domain='example.test')))
    monkeypatch.setattr(akamuinstance.os.path, 'isfile', lambda path: True)
    ca = SimpleNamespace(is_configured=lambda: True)
    instance = akamuinstance.AkamuInstance()
    configure_akamu = Mock()
    configure_gssproxy = Mock()
    configure_httpd = Mock()
    restart = Mock()
    monkeypatch.setattr(instance, '_configure_akamu', configure_akamu)
    monkeypatch.setattr(instance, '_configure_gssproxy', configure_gssproxy)
    monkeypatch.setattr(instance, '_configure_httpd_proxy', configure_httpd)
    monkeypatch.setattr(instance, 'restart', restart)
    httpd = Mock()
    monkeypatch.setattr(akamuinstance.services, 'knownservices',
                        SimpleNamespace(httpd=httpd))
    instance.upgrade_instance(ca=ca)
    httpd.reload_or_restart.assert_called_once()
    configure_akamu.assert_called_once()
    configure_gssproxy.assert_called_once()
    configure_httpd.assert_called_once()
    restart.assert_called_once()
