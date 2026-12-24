# Authors:
#     Alexander Bokovoy <abokovoy@redhat.com>
#     Martin Kosek <mkosek@redhat.com>
#
# Copyright (C) 2011  Red Hat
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

from ipaclient.frontend import MethodOverride
from ipalib.parameters import File
from ipalib.plugable import Registry

register = Registry()


@register(override=True, no_fail=True)
class trust_add(MethodOverride):
    def get_options(self):
        for option in super(trust_add, self).get_options():
            if option.name == 'ca_chain':
                option = option.clone_retype(
                    option.name, File, noextrawhitespace=False)
            yield option

    def interactive_prompt_callback(self, kw):
        """
        Also ensure that realm_admin is prompted for if --admin or
        --trust-secret is not specified when 'ipa trust-add' is run on the
        system.

        Also ensure that realm_passwd is prompted for if --password or
        --trust-secret is not specified when 'ipa trust-add' is run on the
        system.

        A trust to an IPA deployment (--type ipa) needs no credentials
        when it is established with --kuipa-invitation, or when it
        confirms (--kuipa-confirm) or completes a trust that kuipa
        recorded: nothing is prompted for
        unless --admin is given, and then only for its password.
        """

        trust_secret = kw.get('trust_secret')
        realm_admin = kw.get('realm_admin')
        realm_passwd = kw.get('realm_passwd')

        if (trust_secret is None and kw.get('kuipa_invitation') is None
                and kw.get('kuipa_confirm') is None):
            ipa_trust = kw.get('trust_type') == 'ipa'
            if realm_admin is None and not ipa_trust:
                kw['realm_admin'] = self.prompt_param(
                           self.params['realm_admin'])
                realm_admin = kw['realm_admin']

            if realm_passwd is None and (realm_admin is not None
                                         or not ipa_trust):
                kw['realm_passwd'] = self.Backend.textui.prompt_password(
                           self.params['realm_passwd'].label, confirm=False)
