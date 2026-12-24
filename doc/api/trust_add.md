[//]: # (THE CONTENT BELOW IS GENERATED. DO NOT EDIT.)
# trust_add

Add new trust to use.

This command establishes trust relationship to another domain
which becomes 'trusted'. As result, users of the trusted domain
may access resources of this domain.

Trusts to Active Directory domains as well as to other IPA
deployments are supported. The type of the remote deployment is
detected automatically, so --type is usually not required; specify
it explicitly only if the automatic detection is not possible or
you want to override it.

The command can be safely run multiple times against the same domain,
this will cause change to trust relationship credentials on both
sides.

When the trusted IPA administrator uses a one-time password, provide
--otp and --ca-chain. Obtain and verify the remote CA chain in advance;
it anchors secure Kerberos authentication to that deployment.

A trust to another IPA deployment needs no credentials of that deployment
when its administrator invites this one: they run ipa trust-invite there
and give you the invitation, and you run
ipa trust-add DOMAIN --kuipa-invitation --server=SERVER
on a server here, SERVER being a server of the other deployment. The
kuipa daemons of both deployments then agree on the shared secret and
the requested trust direction. This deployment records the trust and
prints a confirmation code; the deployment that issued the invitation
holds the trust pending until its administrator confirms it. Tell them
the code yourself, by a channel where they know it is you (it need not be
secret). To finish the trust there, they run
ipa trust-add DOMAIN --type ipa --kuipa-confirm CODE
which records the trust if the code matches, and sets the ID range of the
users of the trusted domain. A code that does not match records nothing:
check the code and the domain, and if they are right, someone else may
have used the invitation. Without --kuipa-confirm,
ipa trust-add DOMAIN --type ipa only sets the ID range of a trust kuipa
already recorded; it does not change the trust secret when no credentials
or secret are given.

Note that if the command was previously run with a specific range type,
or with automatic detection of the range type, and you want to configure a
different range type, you may need to delete first the ID range using
ipa idrange-del before retrying the command with the desired range type.


### Arguments
|Name|Type|Required
|-|-|-
|cn|:ref:`Str<Str>`|True

### Options
* all : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* raw : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* setattr : :ref:`Str<Str>`
* addattr : :ref:`Str<Str>`
* trust_type : :ref:`StrEnum<StrEnum>`
 * Values: ('ad', 'ipa')
* realm_admin : :ref:`Str<Str>`
* realm_passwd : :ref:`Password<Password>`
* otp : :ref:`Password<Password>`
* ca_chain : :ref:`Str<Str>`
* realm_server : :ref:`Str<Str>`
* trusted_sid : :ref:`Str<Str>`
* trusted_ranges : :ref:`Str<Str>`
* kuipa_invitation : :ref:`Password<Password>`
* kuipa_confirm : :ref:`Str<Str>`
* trust_secret : :ref:`Password<Password>`
* base_id : :ref:`Int<Int>`
* range_size : :ref:`Int<Int>`
* range_type : :ref:`StrEnum<StrEnum>`
 * Values: ('ipa-ad-trust', 'ipa-ad-trust-posix')
* bidirectional : :ref:`Bool<Bool>`
 * Default: False
* outbound : :ref:`Bool<Bool>`
 * Default: False
* external : :ref:`Bool<Bool>`
 * Default: False
* version : :ref:`Str<Str>`

### Output
|Name|Type
|-|-
|result|Entry
|summary|Output
|value|PrimaryKey

[//]: # (ADD YOUR NOTES BELOW. THESE WILL BE PICKED EVERY TIME THE DOCS ARE REGENERATED. //end)
### Semantics

### Notes

### Version differences