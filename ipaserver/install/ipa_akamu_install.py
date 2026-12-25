# Copyright (C) 2026 FreeIPA Contributors, see 'COPYING' for license.

import logging
import os

from ipalib import api
from ipalib.facts import is_ipa_configured
from ipalib.install import sysrestore
from ipaplatform.paths import paths
from ipapython.admintool import AdminTool
from ipaserver.install import (
    akamuinstance, cainstance, installutils, service, sysupgrade)

logger = logging.getLogger(__name__)


class AkamuInstall(AdminTool):
    command_name = "ipa-akamu-install"

    usage = "%prog [options]"

    description = "Install Akamu on a CA-enabled IPA server."

    log_file_name = paths.IPASERVER_AKAMU_INSTALL_LOG

    @classmethod
    def add_options(cls, parser, debug_option=True):
        super(AkamuInstall, cls).add_options(parser, debug_option=True)

    def validate_options(self):
        super(AkamuInstall, self).validate_options(needs_root=True)

        if len(self.args) > 0:
            self.option_parser.error("Too many arguments provided")

    def run(self):
        if not is_ipa_configured():
            print("IPA is not configured.")
            return 2

        if not cainstance.is_ca_installed_locally():
            print("CA is not installed on this server.")
            return 3

        if sysupgrade.get_upgrade_state("akamu", "installed") or \
                os.path.isfile(paths.AKAMU_CONF):
            print("Akamu is already installed on this server.")
            return 4

        api.bootstrap(in_server=True, confdir=paths.ETC_IPA)
        api.finalize()
        api.Backend.ldap2.connect()

        ca = cainstance.CAInstance(
            realm=api.env.realm, host_name=api.env.host)
        # Only __init__ ran for the CA here (never configure_instance), so
        # subject_base and ca_subject are unset; the Akamu RA enrollment
        # reads both.
        ca.subject_base = installutils.find_subject_base() or \
            installutils.default_subject_base(api.env.realm)
        ca.ca_subject = installutils.lookup_ca_subject(api, ca.subject_base)

        akamu = akamuinstance.AkamuInstance(
            sysrestore.FileStore(paths.SYSRESTORE))
        akamu.install_instance(ca)

        # Without this ipactl does not start akamu at boot
        service.sync_services_state(api.env.host)

        return 0
