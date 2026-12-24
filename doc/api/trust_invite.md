[//]: # (THE CONTENT BELOW IS GENERATED. DO NOT EDIT.)
# trust_invite

Invite another IPA deployment to establish a trust with this one.

The invitation is a one-time secret that is valid for the given number of
days. Give it to an administrator of the other deployment over a channel
you trust, as you would an enrollment string. They use it with
ipa trust-add --kuipa-invitation on a server of their deployment, which
needs no credentials of this one. By default the other deployment trusts
this one; use --two-way on both commands for a two-way trust. Their
command prints a confirmation code: once they have told it to you, run
ipa trust-add DOMAIN --type ipa --kuipa-confirm CODE here, which records
the trust and sets the ID range. Until then this deployment does not
use the trust.

EXAMPLES:

Create an invitation for another IPA deployment, valid for two days:
ipa trust-invite --days=2


### Arguments
No arguments.

### Options
* days : :ref:`Int<Int>`
 * Default: 7
* bidirectional : :ref:`Bool<Bool>`
 * Default: False
* version : :ref:`Str<Str>`

### Output
|Name|Type
|-|-
|invitation|Output
|summary|Output

[//]: # (ADD YOUR NOTES BELOW. THESE WILL BE PICKED EVERY TIME THE DOCS ARE REGENERATED. //end)
### Semantics

### Notes

### Version differences