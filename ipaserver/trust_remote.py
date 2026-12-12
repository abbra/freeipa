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
"""Run a command of another IPA deployment's API as its administrator.

``ipa trust-add`` with the other deployment's administrator credentials
configures that deployment's half of the trust through its API. That is done
by the oddjob helper ``org.freeipa.server.trust-remote``, as the other
trust helpers are, and not by the API worker: the Kerberos libraries of the
worker read their configuration once per thread, long before the request,
and would take the hosts of the other realm for hosts of ours. The helper is
a process of its own, which maps the realm before anything has used
Kerberos.

The request is one JSON line on standard input (oddjob passes its argument
there, so that the password is in no process list), the answer one JSON
document on standard output::

    {"action": "info" | "trust_add" | "establish",
     "domain": "b.test", "server": "its KDC" | null,
     "api_server": "master2.b.test",
     "admin": "admin", "password": "...", "otp": "...",
     "cacert": "the CA chain of the deployment, PEM",
     "local_domain": "ipa.test", "local_server": "master1.ipa.test",
     "local_ca_chain": "the originating deployment's CA chain, PEM",
     "trust_secret": "...", "bidirectional": true,
     "trusted_sid": "S-1-5-21-..." | null,
     "trusted_ranges": ["BASE:SIZE", ...]}

``info`` answers ``{"sid": ..., "ranges": [[base, size], ...]}``: the SID of
the deployment's domain (null when it has none) and its local POSIX ID
ranges, ``trust_add`` runs the trust-add of the other deployment that sets
its half up with the given secret and answers ``{}``. ``establish`` obtains
the same metadata, validates it and creates the remote half with one
password-and-OTP authentication. A failure is
``{"error": {"type": ..., "message": ...}}``.
"""

from __future__ import absolute_import

import contextlib
import json
import os
import sys
import tempfile


class AuthenticationError(Exception):
    """The administrator could not authenticate"""


class RemoteValidationError(Exception):
    """Remote trust metadata does not permit establishment"""


def _krb5_overlay(domain, server, default_realm=False):
    """Map the hosts of `domain` to its realm, and name its KDC if given,
    on top of the system configuration"""
    # pylint: disable=import-outside-toplevel
    from ipaplatform.paths import paths
    realm = domain.upper()
    content = '[domain_realm]\n  .{0} = {1}\n  {0} = {1}\n'.format(
        domain, realm)
    if default_realm:
        content += '[libdefaults]\n  default_realm = {}\n'.format(realm)
    if server:
        content += '[realms]\n  {} = {{\n    kdc = {}\n  }}\n'.format(
            realm, server)
    fd, overlay = tempfile.mkstemp(prefix='krb5conf', text=True)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(content)
    os.environ['KRB5_CONFIG'] = ':'.join([overlay, paths.KRB5_CONF])
    return overlay


@contextlib.contextmanager
def _chain_file(pem):
    """A file with the CA chain, for the length of the call"""
    fd, path = tempfile.mkstemp(prefix='ipa-trust-ca-', suffix='.pem')
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as f:
            f.write(pem)
        yield path
    finally:
        os.remove(path)


def run(request):
    """Carry out `request`, return the answer"""
    # Nothing that uses Kerberos may be imported before the overlay is set
    # pylint: disable=import-outside-toplevel
    domain = request['domain']
    if request['action'] == 'establish':
        overlay = _krb5_overlay(domain, request.get('server'),
                                default_realm=True)
    else:
        overlay = _krb5_overlay(domain, request.get('server'))
    try:
        from ipalib import api as local_api, create_api, errors, rpc
        from ipalib.constants import DOMAIN_LEVEL_2
        from ipalib.kinit import kinit_armor, kinit_password
        from ipalib.request import context
        from ipaplatform.paths import paths
        from ipapython.ipautil import format_netloc, private_ccache

        server = (request.get('api_server') or request.get('server')
                  or domain)
        principal = '{}@{}'.format(request['admin'], domain.upper())
        with private_ccache() as ccache, \
                _chain_file(request['cacert']) as cafile:
            if request['action'] == 'establish':
                from subprocess import CalledProcessError
                try:
                    with private_ccache() as armor:
                        kinit_armor(armor, pkinit_anchors=[cafile])
                        kinit_password(
                            principal, request['password'] + request['otp'],
                            ccache_name=ccache, armor_ccache_name=armor)
                except (CalledProcessError, RuntimeError, OSError) as e:
                    raise AuthenticationError(
                        'Password and OTP authentication or FAST armor failed'
                    ) from e
            else:
                try:
                    kinit_password(principal, request['password'])
                except (RuntimeError, OSError) as e:
                    raise AuthenticationError(str(e)) from e
            # the modules of the server's plugins read the environment of
            # the global API when they are imported
            if not local_api.isdone('bootstrap'):
                local_api.bootstrap(in_server=True, context='installer',
                                    confdir=paths.ETC_IPA)
            api = create_api(mode=None)
            api.bootstrap(
                in_server=True,
                context='installer',
                confdir=paths.ETC_IPA,
                xmlrpc_uri='https://%s/ipa/xml' % format_netloc(server))
            api.finalize()
            # The chain of the other deployment is the only anchor: the
            # system's trust does not include it
            context.cert_verifier = lambda host: cafile
            # The commands of this API are the server's own, and would run
            # here: the other server is reached through a JSON-RPC client
            client = rpc.jsonclient(api)
            client.finalize()
            client.connect()
            try:
                level = client.forward('domainlevel_get').get('result')
                if not isinstance(level, int) or level < DOMAIN_LEVEL_2:
                    raise RemoteValidationError(
                        '{} requires domain level {} or higher for '
                        'IPA-to-IPA trusts'.format(domain, DOMAIN_LEVEL_2))
                if request['action'] in ('info', 'establish'):
                    try:
                        trust = client.forward(
                            'trust_show', request['local_domain'], raw=True)
                    except errors.NotFound:
                        direction = None
                    else:
                        direction = int(
                            trust['result']['ipanttrustdirection'][0])
                    info = {'sid': _sid(client), 'ranges': _ranges(client),
                            'direction': direction, 'domain_level': level}
                    if request['action'] == 'info':
                        return info
                    if info['sid'] is None:
                        raise RemoteValidationError(
                            '{} has no domain SID: run ipa-adtrust-install '
                            'there first'.format(domain))
                    expected = 3 if request['bidirectional'] else 2
                    if direction is not None and direction != expected:
                        raise RemoteValidationError(
                            'Delete the existing remote trust before '
                            'changing its direction')
                if request['action'] in ('trust_add', 'establish'):
                    options = dict(
                        trust_type='ipa',
                        trust_secret=request['trust_secret'],
                        realm_server=request['local_server'],
                        ca_chain=request['local_ca_chain'],
                        bidirectional=bool(request['bidirectional']))
                    if not request['bidirectional']:
                        options['outbound'] = True
                    if request.get('trusted_sid'):
                        options['trusted_sid'] = request['trusted_sid']
                    if request.get('trusted_ranges'):
                        options['trusted_ranges'] = request['trusted_ranges']
                    client.forward(
                        'trust_add', request['local_domain'], **options)
                    return info if request['action'] == 'establish' else {}
                raise ValueError('unknown action %r' % request['action'])
            finally:
                client.disconnect()
    finally:
        os.remove(overlay)


def _sid(client):
    # pylint: disable=import-outside-toplevel
    from ipalib import errors
    try:
        result = client.forward('trustconfig_show', trust_type='ad')['result']
    except errors.PublicError:
        return None
    sid = result.get('ipantsecurityidentifier')
    if isinstance(sid, (list, tuple)):
        sid = sid[0] if sid else None
    return sid or None


def _ranges(client):
    result = client.forward('idrange_find', iparangetype='ipa-local',
                            sizelimit=0)['result']
    ranges = []
    for entry in result:
        base, size = entry.get('ipabaseid'), entry.get('ipaidrangesize')
        if isinstance(base, (list, tuple)):
            base = base[0]
        if isinstance(size, (list, tuple)):
            size = size[0]
        ranges.append([int(base), int(size)])
    return sorted(ranges)


def main():
    try:
        request = json.loads(sys.stdin.readline())
        answer = run(request)
    except Exception as e:  # pylint: disable=broad-except
        message = str(e)
        if 'request' in locals() and request.get('action') == 'establish':
            for secret in (request.get('password', '') + request.get('otp', ''),
                           request.get('password'), request.get('otp'),
                           request.get('trust_secret')):
                if secret:
                    message = message.replace(secret, '[redacted]')
        json.dump({'error': {'type': type(e).__name__, 'message': message}},
                  sys.stdout)
        return 0
    json.dump(answer, sys.stdout)
    return 0


if __name__ == '__main__':
    sys.exit(main())
