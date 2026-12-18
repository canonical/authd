---
myst:
  html_meta:
    "description lang=en": "Configure and apply stable Unix IDs from Microsoft Entra ID."
---

(howto::configure-entra-unix-ids)=
# Configure stable Unix IDs from Entra ID

The Microsoft Entra broker can read a Unix UID from the authenticated user and
Unix GIDs from the user's remote groups. It stores the values in `token.json`.
It does not apply them to the authd database during login. After review,
[apply them](#apply-the-cached-values) with `authctl`.

```{note}
This feature is disabled unless `unix_uid_attribute` or
`unix_gid_attribute` is configured.
```

You need a configured Entra app registration ([Configure authd](ref::config)),
an administrator role for extension properties, and Microsoft Graph PowerShell.

## Register and assign extension properties

Create a directory extension with the `Integer` data type on `User` for the UID
and on `Group` for the GID. See Microsoft's
[directory extensions overview](https://learn.microsoft.com/en-us/graph/extensibility-overview#directory-microsoft-entra-id-extensions)
and [Create `extensionProperty` API](https://learn.microsoft.com/en-us/graph/api/application-post-extensionproperty?view=graph-rest-1.0).

Use names such as `uidNumber` and `gidNumber`. Graph returns the full name
`extension_<APP_ID_WITHOUT_HYPHENS>_<PROPERTY_NAME>`. The prefix belongs to the
owning application; Entra Connect and Cloud Sync can use a separate
`Tenant Schema Extension App`. Use the name that Graph returns. Attributes synced
from on-premises Entra Connect change at the source, not through Graph.

Use Graph PowerShell to find the owner and full name:

```powershell
Connect-MgGraph -Scopes "Application.Read.All"
Get-MgApplication -All -Property Id,DisplayName,AppId | ForEach-Object {
  $app = $_
  Get-MgApplicationExtensionProperty -ApplicationId $app.Id -All |
    Where-Object { $_.Name -match '(uidNumber|gidNumber)$' } |
    Select-Object @{Name = "AppDisplayName"; Expression = { $app.DisplayName } }, `
      @{Name = "AppId"; Expression = { $app.AppId } }, Name
} | Format-Table -AutoSize
```

Use the returned `Name` as `unix_uid_attribute` or `unix_gid_attribute`.
`ApplicationId` is the application object ID. `Application.Read.All` requires
admin consent. authd rejects negative, fractional, or zero values, `65534`,
`65535`, `4294967295`, values above `2147483647`, and `61184` through `65519`
(systemd dynamic IDs).

Check the Graph context before you assign values with `-AdditionalProperties`:

```powershell
Connect-MgGraph -Scopes "User.ReadWrite.All", "Group.ReadWrite.All"
Get-MgContext | Select-Object Account, TenantId, Scopes
Update-MgUser -UserId "<USER_UPN>" -AdditionalProperties @{
  "extension_<APP_ID_WITHOUT_HYPHENS>_uidNumber" = 50001
}
Update-MgGroup -GroupId "<GROUP_OBJECT_ID>" -AdditionalProperties @{
  "extension_<APP_ID_WITHOUT_HYPHENS>_gidNumber" = 60001
}
```

Replace `<USER_UPN>` with the sign-in name or object ID, and
`<GROUP_OBJECT_ID>` with the group object ID. The scopes do not prove the Entra
role, so a `403` can still occur. See Microsoft's
[extension permissions guidance](https://learn.microsoft.com/en-us/graph/extensibility-overview#permissions-and-privileges).
Keep the UID and GID mapping under change control.

## Naming and group rules

Do not create a remote group with the same name as a user. authd creates a
private group named like the user, with the user name as UGID. A remote group
with that name has the Entra object ID as UGID. Login fails with an error that
the group already exists in the database with a different UGID. The GID plays
no part. Avoid local group names; `authctl` is the final check for conflicts.

Give every remote group its own name and GID. Names that match in lowercase
conflict, and the broker omits their GID (see the
[flow explanation](../explanation/entra-unix-id-flows)). Groups starting with
`linux-` map to local groups, have no remote GID, and are exempt from
required-GID checks (see the
[group and privilege management reference](reference::group-management)).

> **Note:** `unix_gid_required = true` checks every transitive security group,
> including indirect groups the administrator does not manage. Start with
> `false` until every such group has a GID.

By Microsoft's default setting ("Users can create security groups in Azure
portals, API or PowerShell" is `Yes`), any user can create a security group and
add members. A user can create a group named like an existing group and add a
colleague. The colleague has two different groups with the same name, the GID is
omitted, and with `unix_gid_required = true` login is denied. Restrict
security-group creation when you enable the requirement.

## Configure the broker

Set the attribute names and required flags in the `[msentraid]` section:

```ini
[msentraid]
unix_uid_attribute = uidNumber
unix_gid_attribute = gidNumber
unix_uid_required = false
unix_gid_required = false
```

Configure `issuer` and `client_id` in `[oidc]` as described in
[Configure authd](ref::config). Short attribute names resolve with the
lowercase `[oidc] client_id`, with hyphens removed; a full name such as
`extension_abc123_uidNumber` is used as written.

An empty attribute name disables that lookup. A required flag with an empty
attribute is invalid configuration. An invalid `unix_uid_required` or
`unix_gid_required` value stops the broker from starting, even in compatibility
mode. A wrong attribute name makes the lookup "unavailable"; an empty value is
"not provided". Optional values do not deny login.

With `force_access_check_with_provider = true`, login requires a provider check.
With `false`, returning or offline logins can use cached IDs. A successful
refresh with a missing or invalid required ID denies login either way. See
[Force remote access check with the identity provider](ref::config-force-provider-auth)
and the [flow explanation](../explanation/entra-unix-id-flows).

The UID lookup needs a delegated token with `User.Read`. The group lookup needs
`GroupMember.Read.All` with admin consent. Direct `entra_auth` without
registration needs a `client_secret` and application permissions with admin
consent: `GroupMember.Read.All` for groups and `User.Read.All` for Unix UIDs.
See the [flow explanation](../explanation/entra-unix-id-flows) for the Graph
paths.

Changing an attribute name invalidates cached IDs on the next login. Log in
again before applying values from the cache. For cache invalidation and provider
failures, see the [flow explanation](../explanation/entra-unix-id-flows). Restart
the broker after configuration changes; see [Configure authd](ref::config).

```{warning}
Before you downgrade to an older broker release, remove all four `unix_uid_*`
and `unix_gid_*` keys (`unix_uid_attribute`, `unix_gid_attribute`,
`unix_uid_required`, `unix_gid_required`) from `broker.conf` and its drop-in
files. Older releases run strict config validation, treat unknown keys as
violations, and fail to start.
```

## Inspect `token.json`

For a snap installation, issuer caches are under
`/var/snap/authd-msentraid/current`; otherwise use the broker data directory as
`$DATA_DIR`. Search the current issuer directory without `-L`:

```shell
sudo find /var/snap/authd-msentraid/current/<NORMALIZED_ISSUER>/ -type f -name token.json -print
```

The normalized issuer is the issuer URL without its scheme, with `/` and `:`
replaced by `_`. Do not use `-L`: it follows the `<issuer>/<username>`
compatibility symlink and lists migrated users twice. The whole snap directory
can also match stale issuer directories. Identify a file by its cached name
with `jq -r '.UserInfo.name' /path/to/token.json`.

The authoritative layout is
`$DATA_DIR/<normalized-issuer>/<provider-id>/token.json`. The provider ID is the
stable user identity; a username path can be a migration symlink, but
provider-ID directories are authoritative.

The file contains refresh credentials. Do not copy it; keep it accessible only
to root or the broker service. See the
[flow explanation](../explanation/entra-unix-id-flows) for cache modes.

Inspect the relevant fields with:

```shell
sudo jq '{attributes: .UnixAttributeNames, user: (.UserInfo | {name, uid, groups: [(.groups // [])[] | {name, ugid, gid}]})}' /path/to/token.json
```

The output shows `attributes` (attribute names that produced the IDs), `name`
(cached Entra username), `uid` (cached UID, absent or null when optional and not
provided), and each group's `name`, `ugid`, and `gid`. The relevant paths are
`.UnixAttributeNames`, `.UserInfo.uid`, and `.UserInfo.groups[].gid`. `ugid`
identifies the Entra group. Skip groups with an empty `ugid` (local mappings)
or no cached `gid`.

Matching attribute names show provenance, not freshness. Confirm a completed
online login and check the expected IDs before applying them.

## Apply the cached values

After a configuration change, log in as the user so the cache uses the current
attribute names. The broker ignores old-attribute IDs during login, but the
old values stay in `token.json` until a successful login stores the cache.
Check that `.UnixAttributeNames` matches `broker.conf` before you apply values.

Before you apply the values:

1. Record the user's old UID and GIDs.
2. Check `getent passwd` and `getent group`, including the private group named
   like the user.
3. Stop the user's active sessions with
   `sudo loginctl terminate-user <user>`. `authctl user set-uid` refuses when
   the user has active processes, but `authctl group set-gid` does not check.
4. Use `--` before names that could look like options.

Then apply each value with `authctl` in this order:

```shell
sudo authctl user set-uid <user> <uid>
sudo authctl group set-gid <user> <uid>
sudo authctl group set-gid <normalized-group-name> <gid>
```

Set the GID of the user's private group to the cached UID, as in the second
command. Skip groups with an empty `ugid` or no cached `gid`. If a name starts
with `-`, put `--` before it, for example
`sudo authctl group set-gid -- <normalized-group-name> <gid>`.

`authctl` refuses a UID or GID already in use. `set-uid` re-owns a home directory
with the old UID, and `set-gid` changes the group ownership of a home directory
with the old GID. It does not check the systemd reserved range: the broker
rejects those values, but a hand-typed value is not checked. It does not re-own
files outside the home directory, files owned by a supplementary group, or
POSIX ACLs. Handle those by hand.

## Shared filesystems

This feature only caches IDs for manual `authctl` application after login. It
does not replace NFS ID mapping, Kerberos, or Samba ID mapping. See
[Using authd with NFS](use-with-nfs) and
[Using authd with Samba](use-with-samba) for the existing guidance.
