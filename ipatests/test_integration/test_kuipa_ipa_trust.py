# Copyright (C) 2026 FreeIPA Contributors. See COPYING for license.

"""A trust between two IPA deployments: with a kuipa invitation, and with the
credentials of the other deployment's administrator.

The second deployment is the framework's TRUSTED_IPA domain: a master and a
client in each. With an invitation neither administrator has a credential in
the other realm: B invites (ipa trust-invite), A answers
(ipa trust-add --kuipa-invitation), and the kuipad of each realm derives the
shared secret and records the trust in its own directory, in
cn=ad,cn=trusts, where SSSD looks for it: A at once, B once its
administrator confirms it with the code A printed
(ipa trust-add --kuipa-confirm). With credentials, A's trust-add
sets up both halves through B's API. Either way the users of B must resolve
on the hosts of A with SSSD and tickets must cross.
"""

import base64
import hashlib
import json
import re
import time
import uuid
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.twofactor.hotp import HOTP
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from ipaplatform.paths import paths
from ipaplatform.services import knownservices
from ipatests.pytest_ipa.integration import tasks
from ipatests.test_integration.base import MultiDomainIntegrationTest

TRUSTS_CONTAINER = 'cn=ad,cn=trusts'
KUIPA_TRUSTS = 'cn=trusts,cn=kuipa,cn=etc'


def suffix(host):
    return ','.join('dc=' + p for p in host.domain.name.split('.'))


def ldapsearch(host, base, *args):
    """Search the host's directory over LDAPI as root: the framework needs
    no credential and nothing hides an attribute"""
    return host.run_command([
        'ldapsearch', '-Q', '-LLL', '-o', 'ldif-wrap=no',
        '-H', 'ldapi://%2Frun%2Fslapd-{}.socket'.format(
            host.domain.realm.replace('.', '-')),
        '-Y', 'EXTERNAL', '-b', base + ',' + suffix(host), *args],
        raiseonerr=False).stdout_text


def attrs(ldif):
    """Attribute -> values of the first entry of an LDIF"""
    result = {}
    for line in ldif.splitlines():
        if ': ' in line and not line.startswith('dn:'):
            name, _sep, value = line.partition(': ')
            result.setdefault(name.lower(), []).append(value)
    return result


def trust_dnssec_zone(host, other, tries=24):
    """Make the validating resolver of `host` trust the zone of `other`.

    Both deployments sign their zones, but no parent zone vouches for either
    of them, so the validator has no chain to follow: it is given the key
    that signs the other zone, which the other server serves."""
    domain = other.domain.name
    anchor = None
    for _i in range(tries):
        result = host.run_command(
            ['dig', '@' + other.ip, '+short', domain, 'DNSKEY'],
            raiseonerr=False)
        for line in result.stdout_text.splitlines():
            flags, protocol, algorithm, *material = line.split()
            if flags == '257':
                anchor = '{} {} {} "{}"'.format(
                    flags, protocol, algorithm, ''.join(material))
        if anchor:
            break
        # the zone is signed some time after it is asked to be
        time.sleep(5)
    assert anchor, 'no key signs {} on {}'.format(domain, other.hostname)
    tasks.backup_file(host, paths.NAMED_CUSTOM_CONF)
    config = host.get_file_contents(paths.NAMED_CUSTOM_CONF, encoding='utf-8')
    host.put_file_contents(
        paths.NAMED_CUSTOM_CONF,
        '{}\ntrust-anchors {{\n    "{}." static-key {};\n}};\n'.format(
            config, domain, anchor))
    host.run_command(['systemctl', 'restart',
                      knownservices.named.systemd_name])
    # the zones are loaded from the directory as the server starts
    time.sleep(20)


class TestKuipaIpaTrust(MultiDomainIntegrationTest):
    """B invites A with kuipa: no credential of the other realm is used."""
    topology = 'line'
    num_clients = 1
    num_trusted_clients = 1

    @classmethod
    def install(cls, mh):
        # both deployments, with DNSSEC, as MultiDomainIntegrationTest does
        super().install(mh)
        for master in (cls.master, cls.trusted_master):
            tasks.kinit_admin(master)
            if tasks.domainlevel(master) < 2:
                master.run_command(['ipa', 'domainlevel-set', '2'])
        for master, other in ((cls.master, cls.trusted_master),
                              (cls.trusted_master, cls.master)):
            tasks.kinit_admin(master)
            trust_dnssec_zone(master, other)
            # the other realm's names and Kerberos servers come from its DNS
            master.run_command([
                'ipa', 'dnsforwardzone-add', other.domain.name,
                '--forwarder', other.ip, '--forward-policy=only'])
        # the KDC needs the local domain's NT attributes, its fallback group
        # and the Default Trust View to check the PAC of a cross-realm
        # ticket: ipa-adtrust-install creates them
        for master in (cls.master, cls.trusted_master):
            tasks.install_adtrust(master)

    def invite(self, two_way=False):
        args = ['ipa', 'trust-invite', '--days=1']
        if two_way:
            args.append('--two-way=true')
        out = self.trusted_master.run_command(args).stdout_text
        match = re.search(r'ipa-ku-trust1:\S+', out)
        assert match, out
        return match.group(0)

    def accept(self, invitation, two_way=False):
        """A uses B's invitation; returns the confirmation code A prints"""
        args = ['ipa', 'trust-add', self.trusted_master.domain.name,
                '--type=ipa', '--kuipa-invitation',
                '--server=' + self.trusted_master.hostname]
        if two_way:
            args.append('--two-way=true')
        out = self.master.run_command(
            args, stdin_text=invitation + '\n', raiseonerr=False)
        match = re.search(r'Confirmation code: ([0-9]{4}-[0-9]{4})',
                          out.stdout_text)
        if not match:
            # the inviting realm's daemon logs the refusal reason; the
            # client only ever sees an empty 403
            journal = self.trusted_master.run_command(
                ['journalctl', '-u', 'kuipad', '--since', '-5min'],
                raiseonerr=False).stdout_text
            assert False, 'no confirmation code:\n{}\n--- kuipad journal:\n{}' \
                .format(out.stdout_text + out.stderr_text, journal)
        return match.group(1)

    def confirm(self, code, raiseonerr=True):
        """B's administrator confirms the trust with A's code, which also
        sets the range of A's users and the trust type"""
        return self.trusted_master.run_command(
            ['ipa', 'trust-add', self.master.domain.name, '--type=ipa',
             '--kuipa-confirm', code], raiseonerr=raiseonerr)

    @staticmethod
    def id_ranges(host, range_type):
        """(name, first ID, size) of the ID ranges of `range_type`"""
        out = host.run_command(
            ['ipa', 'idrange-find', '--raw', '--sizelimit=0']).stdout_text
        ranges = []
        for block in out.split('\n\n'):
            fields = dict(re.findall(r'^\s*(\w+): (.*)$', block, re.M))
            if fields.get('iparangetype') == range_type:
                ranges.append((fields['cn'], int(fields['ipabaseid']),
                               int(fields['ipaidrangesize'])))
        return sorted(ranges, key=lambda r: r[1])

    def check_ranges_follow_the_other_realm(self):
        """The users of the other realm keep their IDs: the ID ranges of its
        domain are its own POSIX ranges, whatever they are"""
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            tasks.kinit_admin(host)
            tasks.kinit_admin(other)
            theirs = [r[1:] for r in self.id_ranges(other, 'ipa-local')]
            ours = self.id_ranges(host, 'ipa-ad-trust-posix')
            assert [r[1:] for r in ours] == theirs, (ours, theirs)
            assert ours[0][0] == other.domain.realm + '_id_range'

    def test_invitation_names_the_inviting_realm(self):
        invitation = self.invite()
        version, realm, anchor, direction, secret = invitation.split(':')
        assert version == 'ipa-ku-trust1'
        assert direction == '2'
        assert realm == self.trusted_master.domain.realm
        assert anchor and secret
        # the invitation is a secret: it is not what the server logs
        log = self.trusted_master.get_file_contents(
            '/var/log/httpd/error_log', encoding='utf-8')
        assert secret not in log

    def test_a_wrong_invitation_is_refused_before_kuipad_runs(self):
        invitation = self.invite()
        # an invitation of B for another domain
        result = self.master.run_command([
            'ipa', 'trust-add', 'c.test', '--type=ipa',
            '--kuipa-invitation',
            '--server=' + self.trusted_master.hostname],
            stdin_text=invitation + '\n', raiseonerr=False)
        assert result.returncode != 0
        assert 'not from the realm of domain c.test' in (
            result.stderr_text + result.stdout_text)
        # no trust came of it
        assert 'c.test' not in ldapsearch(
            self.master, TRUSTS_CONTAINER, '-s', 'one', 'cn')

    @pytest.mark.parametrize('issuer_two_way,acceptor_two_way', [
        (False, True), (True, False),
    ])
    def test_invitation_direction_must_match(self, issuer_two_way,
                                             acceptor_two_way):
        invitation = self.invite(two_way=issuer_two_way)
        args = ['ipa', 'trust-add', self.trusted_master.domain.name,
                '--type=ipa', '--kuipa-invitation',
                '--server=' + self.trusted_master.hostname]
        if acceptor_two_way:
            args.append('--two-way=true')
        result = self.master.run_command(
            args, stdin_text=invitation + '\n', raiseonerr=False)
        assert result.returncode != 0
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            assert not ldapsearch(
                host, 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER),
                '-s', 'base', 'cn')

    def test_invitation_direction_cannot_be_widened(self):
        parts = self.invite().split(':')
        parts[3] = '3'
        result = self.master.run_command([
            'ipa', 'trust-add', self.trusted_master.domain.name,
            '--type=ipa', '--kuipa-invitation', '--two-way=true',
            '--server=' + self.trusted_master.hostname],
            stdin_text=':'.join(parts) + '\n', raiseonerr=False)
        assert result.returncode != 0
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            assert not ldapsearch(
                host, 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER),
                '-s', 'base', 'cn')

    def test_establish_the_trust(self):
        """A consumes B's invitation; A records the trust, B once its
        administrator confirms it with the code A printed"""
        invitation = self.invite(two_way=True)
        code = self.accept(invitation, two_way=True)
        b_trust = 'cn={},{}'.format(self.master.domain.name, TRUSTS_CONTAINER)
        # B holds the trust pending: no trusted domain object, no keys
        assert not ldapsearch(self.trusted_master, b_trust, '-s', 'base',
                              'cn')
        assert 'ipaKUTrustPending' in ldapsearch(
            self.trusted_master, KUIPA_TRUSTS, '-s', 'base',
            'ipaKUTrustPending')
        # a code that is not A's records nothing
        wrong = '{:04d}-{}'.format((int(code[:4]) + 1) % 10000, code[5:])
        assert self.confirm(wrong, raiseonerr=False).returncode != 0
        assert not ldapsearch(self.trusted_master, b_trust, '-s', 'base',
                              'cn')
        self.confirm(code)
        assert ldapsearch(self.trusted_master, b_trust, '-s', 'base', 'cn')
        assert 'ipaKUTrustPending' not in ldapsearch(
            self.trusted_master, KUIPA_TRUSTS, '-s', 'base',
            'ipaKUTrustPending')
        # confirmed once only
        assert self.confirm(code, raiseonerr=False).returncode != 0

    def check_invitation_direction_change_rejected(self, two_way):
        pairs = ((self.master, self.trusted_master),
                 (self.trusted_master, self.master))

        def trust_state(host, other):
            base = 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER)
            data = ldapsearch(
                host, base, '-s', 'sub', '(objectClass=*)',
                'ipaNTTrustDirection', 'ipaPartnerTrustType',
                'krbPrincipalName', 'krbPrincipalKey')
            return hashlib.sha256(
                '\n'.join(sorted(data.splitlines())).encode()).digest()

        before = [trust_state(host, other) for host, other in pairs]
        for issuer, acceptor in pairs:
            tasks.kinit_admin(issuer)
            tasks.kinit_admin(acceptor)
            invite_args = ['ipa', 'trust-invite', '--days=1']
            add_args = ['ipa', 'trust-add', issuer.domain.name, '--type=ipa',
                        '--kuipa-invitation', '--server=' + issuer.hostname]
            if two_way:
                invite_args.append('--two-way=true')
                add_args.append('--two-way=true')
            out = issuer.run_command(invite_args).stdout_text
            match = re.search(r'ipa-ku-trust1:\S+', out)
            assert match, out
            result = acceptor.run_command(
                add_args, stdin_text=match.group(0) + '\n', raiseonerr=False)
            assert result.returncode != 0
            assert [trust_state(host, other) for host, other in pairs] == before

    def test_two_way_invitation_cannot_be_downgraded(self):
        self.check_invitation_direction_change_rejected(two_way=False)

    def test_trusted_domain_objects_are_in_cn_ad(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            tdo = attrs(ldapsearch(
                host, 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER),
                '-s', 'base'))
            assert tdo, 'no TDO of {} on {}'.format(other.domain.name,
                                                    host.hostname)
            # two-way, an IPA trust, no SID
            assert tdo['ipanttrustdirection'] == ['3']
            assert tdo['ipapartnertrusttype'] == ['35']
            assert tdo['ipanttrustpartner'] == [other.domain.name]
            # the other realm's domain SID came with the exchange: the KDC
            # checks the PAC of its users against it
            own_sid = attrs(ldapsearch(
                other, 'cn={},cn=ad,cn=etc'.format(other.domain.name),
                '-s', 'base', 'ipaNTSecurityIdentifier'))
            assert tdo['ipanttrusteddomainsid'] == own_sid[
                'ipantsecurityidentifier']
            assert 'ipaTrustObject'.lower() in [
                oc.lower() for oc in tdo['objectclass']]
            # nothing in the place the first attempt used
            assert not ldapsearch(
                host, 'cn=ipa,cn=trusts', '-s', 'base', 'cn')

    def test_cross_realm_principals_are_children_of_the_tdo(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            own, theirs = host.domain.realm, other.domain.realm
            base = 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER)
            out = ldapsearch(host, base, '-s', 'one',
                             '(objectClass=krbPrincipal)',
                             'krbPrincipalName')
            names = {n.lower() for n in attrs(out)['krbprincipalname']}
            for principal in ('krbtgt/{}@{}'.format(own, theirs),
                              'krbtgt/{}@{}'.format(theirs, own)):
                assert principal.lower() in names, (principal, names)
            # none of them under the realm container any more
            assert not ldapsearch(
                host, 'cn={},cn=kerberos'.format(own), '-s', 'one',
                '(krbPrincipalName=krbtgt/{}@*)'.format(theirs), 'dn')

    def test_the_id_ranges_of_the_trusted_domain_are_its_posix_ranges(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            tasks.kinit_admin(host)
            out = host.run_command([
                'ipa', 'idrange-show', other.domain.realm + '_id_range',
                '--raw']).stdout_text
            assert 'iparangetype: ipa-ad-trust-posix' in out, out
            assert 'ipanttrusteddomainsid: S-1-5-21-' in out, out
        self.check_ranges_follow_the_other_realm()

    @staticmethod
    def kvno_across(host, other, tries=12):
        """A service ticket of the other realm for the admin of `host`.

        The KDC of the other realm learns of the trust when it next reloads
        its trusted domains, at most once a minute, so the first requests
        after the trust was made may be refused."""
        tasks.kinit_admin(host)
        service = 'host/{}@{}'.format(other.hostname, other.domain.realm)
        for _i in range(tries):
            result = host.run_command(['kvno', service], raiseonerr=False)
            if result.returncode == 0:
                break
            time.sleep(10)
        assert result.returncode == 0, result.stderr_text
        tickets = host.run_command(['klist']).stdout_text
        assert service in tickets

    def resolve_user(self, host, name, uid, tries=24):
        """Wait for SSSD on `host` to resolve the user of the other realm"""
        tasks.clear_sssd_cache(host)
        entry = ''
        for _i in range(tries):
            result = host.run_command(['getent', 'passwd', name],
                                      raiseonerr=False)
            entry = result.stdout_text.strip()
            if result.returncode == 0 and entry:
                break
            time.sleep(5)
        assert entry, 'SSSD on {} does not resolve {}'.format(
            host.hostname, name)
        assert entry.split(':')[2] == uid, entry
        ids = host.run_command(['id', name]).stdout_text
        assert 'uid={}'.format(uid) in ids, ids

    def check_sssd_resolves_remote_user(self):
        remote = self.trusted_master
        out = remote.run_command(['ipa', 'user-show', 'buser', '--raw']
                                 ).stdout_text
        uid = re.search(r'uidnumber: (\d+)', out).group(1)
        name = 'buser@' + remote.domain.name
        for host in (self.master, self.clients[0]):
            self.resolve_user(host, name, uid)

    @pytest.mark.usefixtures('_remote_user')
    def test_sssd_resolves_users_of_the_trusted_realm(self):
        """SSSD on the master and on a client of A resolves a user of B,
        with the POSIX ID B gave it"""
        self.check_sssd_resolves_remote_user()

    def test_trust_shows_with_the_ipa_commands(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            tasks.kinit_admin(host)
            out = host.run_command(
                ['ipa', 'trust-show', other.domain.name]).stdout_text
            assert 'Bidirectional' in out or 'Two-way' in out or (
                'two-way' in out.lower()), out
            find = host.run_command(['ipa', 'trust-find']).stdout_text
            assert other.domain.name in find

    def test_kuipa_records_the_partner(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            values = attrs(ldapsearch(
                host, KUIPA_TRUSTS, '-s', 'base', 'ipaKUTrustedRealm'))
            partners = [json.loads(v) for v in values['ipakutrustedrealm']]
            assert [p['realm'] for p in partners] == [other.domain.realm]
            assert other.domain.name == partners[0]['domain']
            assert partners[0]['anchors']

    def test_a_ticket_of_a_realm_reaches_the_other(self):
        """The cross-realm keys of both realms agree"""
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            self.kvno_across(host, other)

    def test_invitation_is_used_once(self):
        invitation = self.invite(two_way=True)
        # the range of the trust exists since the first time; a renewal by
        # the same realm, with the same anchors, may be confirmed
        args = ['ipa', 'trust-add', self.trusted_master.domain.name,
                '--type=ipa', '--kuipa-invitation', '--two-way=true',
                '--server=' + self.trusted_master.hostname]
        code = self.accept(invitation, two_way=True)
        again = self.master.run_command(
            args, stdin_text=invitation + '\n', raiseonerr=False)
        assert again.returncode != 0
        self.confirm(code)

    def test_deleting_a_trust_removes_the_kuipa_partner(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            tasks.kinit_admin(host)
            host.run_command(['ipa', 'trust-del', other.domain.name])
            assert not ldapsearch(
                host, 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER),
                '-s', 'base', 'cn')
            values = attrs(ldapsearch(
                host, KUIPA_TRUSTS, '-s', 'base', 'ipaKUTrustedRealm'))
            assert 'ipakutrustedrealm' not in values

    def forget_ranges(self, host, other):
        """Delete the ID ranges of the other realm that a trust left behind:
        trust-del keeps them, and ranges that exist cannot be given others"""
        for name, _base, _size in self.id_ranges(host, 'ipa-ad-trust-posix'):
            if name.startswith(other.domain.realm + '_id_range'):
                host.run_command(['ipa', 'idrange-del', name])

    def test_trust_with_the_credentials_of_the_other_administrator(self):
        """A's trust-add sets up both halves through B's API, anchored on B's
        CA chain fetched on first use: no invitation, no kuipad"""
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            self.forget_ranges(host, other)
        out = self.master.run_command([
            'ipa', 'trust-add', self.trusted_master.domain.name,
            '--type=ipa', '--admin', 'admin', '--password',
            '--two-way=true'],
            stdin_text=self.trusted_master.config.admin_password + '\n'
        ).stdout_text
        # the CA chain of B was accepted on first use, and says so
        assert 'SHA-256' in out, out

    def test_credentials_trust_objects_carry_the_sids(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            tdo = attrs(ldapsearch(
                host, 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER),
                '-s', 'base'))
            assert tdo, 'no TDO of {} on {}'.format(other.domain.name,
                                                    host.hostname)
            assert tdo['ipanttrustdirection'] == ['3']
            assert tdo['ipapartnertrusttype'] == ['35']
            own_sid = attrs(ldapsearch(
                other, 'cn={},cn=ad,cn=etc'.format(other.domain.name),
                '-s', 'base', 'ipaNTSecurityIdentifier'))
            assert tdo['ipanttrusteddomainsid'] == own_sid[
                'ipantsecurityidentifier']
            # kuipa had no part in it
            assert 'ipakutrustedrealm' not in attrs(ldapsearch(
                host, KUIPA_TRUSTS, '-s', 'base', 'ipaKUTrustedRealm'))

    def test_credentials_trust_ranges_are_the_posix_ranges_too(self):
        self.check_ranges_follow_the_other_realm()

    def test_a_ticket_crosses_a_credentials_trust(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            self.kvno_across(host, other)

    @pytest.mark.usefixtures('_remote_user')
    def test_sssd_resolves_users_over_a_credentials_trust(self):
        self.check_sssd_resolves_remote_user()

    def test_a_credentials_trust_is_deleted_too(self):
        for host, other in ((self.master, self.trusted_master),
                            (self.trusted_master, self.master)):
            tasks.kinit_admin(host)
            host.run_command(['ipa', 'trust-del', other.domain.name])
            assert not ldapsearch(
                host, 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER),
                '-s', 'base', 'cn')

    @pytest.mark.usefixtures('_remote_user')
    @pytest.mark.parametrize('method', ['invitation', 'credentials'])
    def test_default_one_way_trust(self, method):
        """A accepts B's trust: B's users can access A, not vice versa."""
        pairs = ((self.master, self.trusted_master, '1'),
                 (self.trusted_master, self.master, '2'))
        for host, other, _direction in pairs:
            self.forget_ranges(host, other)
        try:
            if method == 'invitation':
                self.confirm(self.accept(self.invite()))
            else:
                self.master.run_command([
                    'ipa', 'trust-add', self.trusted_master.domain.name,
                    '--type=ipa', '--admin', 'admin', '--password'],
                    stdin_text=self.trusted_master.config.admin_password + '\n')

            if method == 'invitation':
                self.check_invitation_direction_change_rejected(two_way=True)

            for host, other, direction in pairs:
                base = 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER)
                tdo = attrs(ldapsearch(host, base, '-s', 'base'))
                assert tdo['ipanttrustdirection'] == [direction]
                assert tdo['ipapartnertrusttype'] == [str(32 + int(direction))]
                sid = attrs(ldapsearch(
                    other, 'cn={},cn=ad,cn=etc'.format(other.domain.name),
                    '-s', 'base', 'ipaNTSecurityIdentifier'))
                assert tdo['ipanttrusteddomainsid'] == sid[
                    'ipantsecurityidentifier']
                values = attrs(ldapsearch(
                    host, KUIPA_TRUSTS, '-s', 'base', 'ipaKUTrustedRealm'))
                partners = [json.loads(v) for v in
                            values.get('ipakutrustedrealm', [])]
                assert [p['realm'] for p in partners] == (
                    [other.domain.realm] if method == 'invitation' else [])
                principal = 'krbtgt/{}@{}'.format(
                    self.master.domain.realm, self.trusted_master.domain.realm)
                reverse = 'krbtgt/{}@{}'.format(
                    self.trusted_master.domain.realm, self.master.domain.realm)
                assert ldapsearch(host, base, '-s', 'one',
                                  '(krbPrincipalName={})'.format(principal),
                                  'dn')
                assert not ldapsearch(host, base, '-s', 'one',
                                      '(krbPrincipalName={})'.format(reverse),
                                      'dn')

            self.check_ranges_follow_the_other_realm()
            # Discard cached TDOs and keys from the preceding two-way trust.
            for host, _other, _direction in pairs:
                host.run_command(['systemctl', 'restart', 'krb5kdc'])
            self.kvno_across(self.trusted_master, self.master)
            tasks.kinit_admin(self.master)
            service = 'host/{}@{}'.format(
                self.trusted_master.hostname,
                self.trusted_master.domain.realm)
            denied = self.master.run_command(
                ['kvno', service], raiseonerr=False)
            assert denied.returncode != 0, denied.stdout_text
            self.check_sssd_resolves_remote_user()
        finally:
            for host, other, _direction in pairs:
                tasks.kinit_admin(host)
                base = 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER)
                if ldapsearch(host, base, '-s', 'base', 'cn'):
                    host.run_command(['ipa', 'trust-del', other.domain.name])
                assert not ldapsearch(host, base, '-s', 'base', 'cn')
                values = attrs(ldapsearch(
                    host, KUIPA_TRUSTS, '-s', 'base', 'ipaKUTrustedRealm'))
                assert 'ipakutrustedrealm' not in values
                self.forget_ranges(host, other)

    @pytest.mark.parametrize('otptype', ['hotp', 'totp'])
    @pytest.mark.parametrize('two_way', [False, True])
    def test_credentials_trust_with_otp(self, otptype, two_way):
        remote = self.trusted_master
        client = self.clients[0]
        user = 'otp-trust-' + uuid.uuid4().hex[:12]
        password = 'OtpTrustPassword123!'
        pairs = ((self.master, remote), (remote, self.master))
        for host, other in pairs:
            assert not ldapsearch(
                host, 'cn={},{}'.format(other.domain.name, TRUSTS_CONTAINER),
                '-s', 'base', 'cn')
        for host, other in pairs:
            self.forget_ranges(host, other)
        assert remote.run_command(
            ['ipa', 'user-show', user], raiseonerr=False).returncode != 0

        ca_path = client.run_command([
            'mktemp', '/etc/ipa/otp-trust-ca.XXXXXXXX']).stdout_text.strip()
        try:
            ca_pem = remote.get_file_contents(paths.IPA_CA_CRT)
            client.put_file_contents(ca_path, ca_pem)
            client.run_command(['chmod', '644', ca_path])
            assert self.master.run_command(
                ['test', '-e', ca_path], raiseonerr=False).returncode != 0
            tasks.create_active_user(remote, user, password)
            tasks.kinit_admin(remote)
            remote.run_command(
                ['ipa', 'group-add-member', 'admins', '--users', user])
            remote.run_command(
                ['ipa', 'group-add-member', 'trust admins', '--users', user])
            remote.run_command(
                ['ipa', 'user-mod', user, '--user-auth-type=otp'])
            output = remote.run_command([
                'ipa', 'otptoken-add', '--owner', user, '--type', otptype,
                '--digits', '6', '--algo', 'sha1', '--no-qrcode',
            ]).stdout_text
            uri = re.search(r'URI:\s*(\S+)', output).group(1)
            query = parse_qs(urlparse(uri).query)
            key = base64.b32decode(query['secret'][0])
            if otptype == 'hotp':
                token = HOTP(key, 6, hashes.SHA1(), default_backend())
            else:
                token = TOTP(key, 6, hashes.SHA1(), int(query['period'][0]),
                             default_backend())

            # The RPC client reads credentials from stdin, never argv.
            script = (
                'import json, sys\n'
                'from ipalib import api\n'
                'domain, options = json.load(sys.stdin)\n'
                "api.bootstrap(context='cli')\n"
                'with api:\n'
                '    api.Command.trust_add(domain, **options)\n'
            )
            options = {
                'trust_type': 'ipa',
                'realm_admin': user,
                'realm_passwd': password,
                'bidirectional': two_way,
            }

            def add(otp, ca=True):
                args = dict(options, otp=otp)
                if ca:
                    args['ca_chain'] = ca_pem.decode('utf-8')
                return self.master.run_command(
                    ['python3', '-c', script],
                    stdin_text=json.dumps([remote.domain.name, args]),
                    raiseonerr=False)

            def assert_no_trust():
                for host, other in pairs:
                    assert not ldapsearch(
                        host, 'cn={},{}'.format(
                            other.domain.name, TRUSTS_CONTAINER),
                        '-s', 'base', 'cn')

            def remove_trust():
                for host, other in pairs:
                    tasks.kinit_admin(host)
                    base = 'cn={},{}'.format(
                        other.domain.name, TRUSTS_CONTAINER)
                    if ldapsearch(host, base, '-s', 'base', 'cn'):
                        host.run_command(
                            ['ipa', 'trust-del', other.domain.name])
                    self.forget_ranges(host, other)

            value = token.generate(
                0 if otptype == 'hotp' else int(time.time())).decode('ascii')
            missing_ca = add(value, ca=False)
            assert missing_ca.returncode != 0
            output = missing_ca.stdout_text + missing_ca.stderr_text
            assert 'ca' in output.lower()
            assert_no_trust()

            wrong = '{:06d}'.format((int(value) + 1) % 1000000)
            rejected = add(wrong)
            assert rejected.returncode != 0
            output = rejected.stdout_text + rejected.stderr_text
            assert 'authenticat' in output.lower()
            assert_no_trust()

            value = token.generate(
                0 if otptype == 'hotp' else int(time.time())).decode('ascii')
            if otptype == 'hotp':
                command = [
                    'ipa', 'trust-add', remote.domain.name, '--type=ipa',
                    '--admin', user, '--password', '--otp',
                    '--ca-chain', ca_path,
                ]
                if two_way:
                    command.append('--two-way=true')
                tasks.kinit_admin(client)
                accepted = client.run_command(
                    command, stdin_text=password + '\n' + value + '\n',
                    raiseonerr=False)
            else:
                accepted = add(value)
            assert accepted.returncode == 0, accepted.stderr_text
            for host, other in pairs:
                tdo = attrs(ldapsearch(
                    host, 'cn={},{}'.format(other.domain.name,
                                            TRUSTS_CONTAINER),
                    '-s', 'base'))
                direction = '3' if two_way else (
                    '1' if host is self.master else '2')
                assert tdo['ipanttrustdirection'] == [direction]

            remove_trust()
            replay = add(value)
            assert replay.returncode != 0
            output = replay.stdout_text + replay.stderr_text
            assert 'authenticat' in output.lower()
            assert_no_trust()
        finally:
            try:
                for host, other in pairs:
                    tasks.kinit_admin(host)
                    base = 'cn={},{}'.format(
                        other.domain.name, TRUSTS_CONTAINER)
                    if ldapsearch(host, base, '-s', 'base', 'cn'):
                        host.run_command(
                            ['ipa', 'trust-del', other.domain.name])
                    self.forget_ranges(host, other)
            finally:
                try:
                    tasks.kinit_admin(remote)
                    remote.run_command(
                        ['ipa', 'user-del', user], raiseonerr=False)
                finally:
                    client.run_command(['rm', '-f', ca_path])

    @pytest.fixture
    def _remote_user(self):
        """A user of B, with a POSIX ID of B's range"""
        remote = self.trusted_master
        tasks.kinit_admin(remote)
        if remote.run_command(['ipa', 'user-show', 'buser'],
                              raiseonerr=False).returncode != 0:
            remote.run_command(['ipa', 'user-add', 'buser',
                                '--first=B', '--last=User'])

    @pytest.fixture(autouse=True)
    def _admin_ticket(self):
        tasks.kinit_admin(self.master)
        tasks.kinit_admin(self.trusted_master)


class TestKuipaDomainLevel(MultiDomainIntegrationTest):
    """Upgrade two independent level-1 realms before establishing a trust."""

    topology = 'line'
    domain_level = 1
    num_clients = 1

    @classmethod
    def install(cls, mh):
        super().install(mh)
        for master, other in ((cls.master, cls.trusted_master),
                              (cls.trusted_master, cls.master)):
            tasks.kinit_admin(master)
            trust_dnssec_zone(master, other)
            master.run_command([
                'ipa', 'dnsforwardzone-add', other.domain.name,
                '--forwarder', other.ip, '--forward-policy=only'])
            tasks.install_adtrust(master)

    def test_domain_level_transition(self):
        a, b = self.master, self.trusted_master
        client = self.clients[0]
        tasks.kinit_admin(client)
        ca_a = b.run_command([
            'mktemp', '/etc/ipa/peer-trust-ca.XXXXXXXX']).stdout_text.strip()
        ca_b = client.run_command([
            'mktemp', '/etc/ipa/peer-trust-ca.XXXXXXXX']).stdout_text.strip()
        b.put_file_contents(ca_a, a.get_file_contents(paths.IPA_CA_CRT))
        client.put_file_contents(ca_b, b.get_file_contents(paths.IPA_CA_CRT))
        b.run_command(['chmod', '644', ca_a])
        client.run_command(['chmod', '644', ca_b])
        pairs = ((a, b), (b, a))
        for host in (a, b):
            tasks.kinit_admin(host)
            assert tasks.domainlevel(host) == 1

        def state():
            return [
                (ldapsearch(host, 'cn={},{}'.format(
                    other.domain.name, TRUSTS_CONTAINER), '-s', 'sub',
                    '(objectClass=*)'),
                 ldapsearch(host, KUIPA_TRUSTS, '-s', 'base',
                            'ipaKUTrustInvitation', 'ipaKUTrustedRealm'),
                 host.run_command([
                     'ipa', 'idrange-find', '--raw', '--sizelimit=0'
                 ]).stdout_text)
                for host, other in pairs
            ]

        def rejected(host, command, stdin=None, check_level=True):
            before = state()
            result = host.run_command(command, stdin_text=stdin,
                                      raiseonerr=False)
            assert result.returncode != 0
            if check_level:
                assert 'domain level 2' in (
                    result.stdout_text + result.stderr_text).lower()
            assert state() == before

        try:
            rejected(b, ['ipa', 'trust-invite', '--days=1'])
            rejected(b, ['/usr/libexec/kuipad', 'trust-invitation',
                         '--days', '1'])
            rejected(b, ['ipa', 'trust-add', a.domain.name, '--type=ipa',
                         '--trust-secret', '--server=' + a.hostname,
                         '--ca-chain', ca_a], 'SharedTrustSecret123!\n',
                     check_level=False)
            rejected(b, ['ipa', 'trust-add', a.domain.name, '--type=ipa',
                         '--admin', 'admin', '--password'],
                     a.config.admin_password + '\n')

            a.run_command(['ipa', 'domainlevel-set', '2'])
            out = a.run_command(['ipa', 'trust-invite', '--days=1']
                                ).stdout_text
            invitation = re.search(r'ipa-ku-trust1:\S+', out).group(0)
            rejected(client, [
                'ipa', 'trust-add', b.domain.name, '--type=ipa',
                '--trust-secret', '--server=' + b.hostname,
                '--ca-chain', ca_b], 'SharedTrustSecret123!\n',
                check_level=False)
            rejected(b, ['ipa', 'trust-add', a.domain.name, '--type=ipa',
                         '--kuipa-invitation', '--server=' + a.hostname],
                     invitation + '\n')
            rejected(b, ['/usr/libexec/kuipad', 'establish-trust',
                         '--invitation-file', '-', '--server', a.hostname],
                     invitation + '\n')
            rejected(a, ['ipa', 'trust-add', b.domain.name, '--type=ipa',
                         '--admin', 'admin', '--password'],
                     b.config.admin_password + '\n')

            b.run_command(['ipa', 'domainlevel-set', '2'])
            a.run_command(['ipa', 'trust-add', b.domain.name, '--type=ipa',
                           '--admin', 'admin', '--password'],
                          stdin_text=b.config.admin_password + '\n')
            for host, other in pairs:
                assert ldapsearch(host, 'cn={},{}'.format(
                    other.domain.name, TRUSTS_CONTAINER), '-s', 'base', 'cn')
                host.run_command(['ipa', 'trust-del', other.domain.name])
                host.run_command(['ipa', 'idrange-del',
                                  other.domain.realm + '_id_range'],
                                 raiseonerr=False)

            secret = 'SharedTrustSecret123!\n'
            direct = ['ipa', 'trust-add', b.domain.name, '--type=ipa',
                      '--trust-secret', '--two-way=true',
                      '--server=' + b.hostname]
            for args in (direct, direct + ['--ca-chain', paths.IPA_CA_CRT]):
                before = state()
                result = client.run_command(args, stdin_text=secret,
                                            raiseonerr=False)
                assert result.returncode != 0
                assert state() == before
            before = state()
            result = client.run_command([
                'ipa', 'trust-add', b.domain.name, '--type=ipa',
                '--trust-secret', '--ca-chain', ca_b],
                stdin_text=secret, raiseonerr=False)
            assert result.returncode != 0
            assert state() == before
            rejected(client, [
                'ipa', 'trust-add', b.domain.name, '--type=ipa',
                '--trust-secret', '--server=' + a.hostname,
                '--ca-chain', paths.IPA_CA_CRT], secret, check_level=False)

            client.run_command(direct + ['--ca-chain', ca_b],
                               stdin_text=secret)
            b.run_command([
                'ipa', 'trust-add', a.domain.name, '--type=ipa',
                '--trust-secret', '--two-way=true', '--server=' + a.hostname,
                '--ca-chain', ca_a], stdin_text=secret)
            for host, other in pairs:
                assert ldapsearch(host, 'cn={},{}'.format(
                    other.domain.name, TRUSTS_CONTAINER), '-s', 'base', 'cn')
                host.run_command(['ipa', 'trust-del', other.domain.name])
                host.run_command(['ipa', 'idrange-del',
                                  other.domain.realm + '_id_range'],
                                 raiseonerr=False)

            out = b.run_command(
                ['ipa', 'trust-add', a.domain.name, '--type=ipa',
                 '--kuipa-invitation', '--server=' + a.hostname],
                stdin_text=invitation + '\n').stdout_text
            code = re.search(
                r'Confirmation code: ([0-9]{4}-[0-9]{4})', out).group(1)
            a.run_command(['ipa', 'trust-add', b.domain.name, '--type=ipa',
                           '--kuipa-confirm', code])
            for host, other in pairs:
                assert ldapsearch(host, 'cn={},{}'.format(
                    other.domain.name, TRUSTS_CONTAINER), '-s', 'base', 'cn')
        finally:
            client.run_command(['rm', '-f', ca_b])
            b.run_command(['rm', '-f', ca_a])
            for host, other in pairs:
                tasks.kinit_admin(host)
                if ldapsearch(host, 'cn={},{}'.format(
                        other.domain.name, TRUSTS_CONTAINER), '-s', 'base',
                        'cn'):
                    host.run_command(['ipa', 'trust-del', other.domain.name])
                host.run_command(['ipa', 'idrange-del',
                                  other.domain.realm + '_id_range'],
                                 raiseonerr=False)
