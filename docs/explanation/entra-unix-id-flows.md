---
myst:
  html_meta:
    "description lang=en":
      "Microsoft Entra UID and GID discovery flows in authd."
---

# Microsoft Entra Unix ID flows

This document explains how authd reads and caches Microsoft Entra Unix UIDs
and GIDs, and how they affect login. The broker reads IDs from Entra extension
attributes and stores them in `token.json`. Administrators inspect and apply
them with `authctl`. Login does not apply the values to the authd database.

## Values and configuration

The broker handles three values:

- **UID**: the numeric Unix user ID from an attribute on the Entra user.
- **GID**: the numeric Unix group ID from an attribute on each remote Entra
  group.
- **UGID**: the stable Entra object ID of a group. It is not a Unix GID. It
  identifies the group in the cache and in conflict messages.

The feature is disabled when `unix_uid_attribute` and
`unix_gid_attribute` are both empty. A short attribute name is resolved with
the lowercase `[oidc] client_id`. For example, `uidNumber` becomes
`extension_<client-id-without-hyphens>_uidNumber`. A name that starts with
`extension_` is passed to Entra as written. A required flag without its
matching attribute is an invalid configuration. See the
[configuration how-to](../howto/configure-entra-unix-ids) for setup and apply
steps.

## ID validation

A directory value is accepted only when it is a positive integer in the
signed 32-bit range. The broker rejects:

- zero and negative values
- fractions and non-finite values
- `65534` and `65535`
- `61184` through `65519`, which systemd reserves for dynamic users and groups
- values above `2147483647`

The Graph client reads every JSON number as a 64-bit float before the broker
validates it. A decimal such as `1.0000000000000000001` can round to `1.0`
and be accepted as ID 1. A value that stays fractional is rejected. The Unix
ID attributes are registered as integers, so Graph should not return
fractional values.

The broker omits an ambiguous GID instead of choosing by response order. A GID
is ambiguous when two different Entra groups have the same normalized name, or
when two different groups have the same GID. For a name collision, the broker
merges the members and drops the GID. Rename one group to fix this; changing
the GIDs does not help. For a GID collision, give each group its own GID. The
broker logs a warning with the affected groups.

## Graph access

Groups and UID use separate Graph tokens. The registration path is chosen by
the presence of cached registration data (`len(DeviceRegistrationData) > 0`),
not by the current `register_device` setting. UID needs `User.Read` as a
delegated scope or `User.Read.All` as an application permission with admin
consent for the app-only path; it does not depend on how groups were fetched.
Groups need `GroupMember.Read.All`, as a delegated scope or as an application
permission with admin consent for the app-only path. The broker uses the
current token when it already has the needed scope.

| Condition | Groups | UID |
| --- | --- | --- |
| Registration data is in the cached token (whatever `register_device` is now) | Exchange requesting `GroupMember.Read.All` | A **separate** exchange requesting `User.Read` |
| No registration data and the current token has the scope | Current token | Current token (needs `User.Read` or `User.Read.All`) |
| No registration data, the token lacks the needed scope, a client secret is set | App-only token (`/users/<id>/transitiveMemberOf`) | App-only token (`/users/<id>`, needs application `User.Read.All` with admin consent) |
| `entra_auth` without registration and without a client secret | Invalid configuration (startup error) | n/a |

Without registration data, a client secret, and the needed delegated scope on
the current token, the group fetch or UID lookup fails.

## Failure policy

"Not provided" means the attribute has no value or has an invalid value.
"Unavailable" means the broker could not read it.

| Situation | Device-code login | Returning `password` / `entra_auth` login |
| --- | --- | --- |
| Required ID not provided in a fresh lookup | Denied, with force on or off | Denied, with force on or off |
| Required ID unavailable (Graph error, token failure) | Force: denied. No force: cached value kept, or empty | Same |
| Group fetch fails | **Denied** | Cached groups used. Denied only if force is on **and** a required ID is set |
| Groups fetched, only the Unix step fails | Fresh groups kept. Optional ID: cached value kept with a warning | Same |
| Device disabled or invalid redirect URI | Denied | Denied |
| Offline | n/a | Cached values used. Force on: denied |
| Persisting the result fails | Force: denied. Otherwise a required ID that is not already stored on disk (missing or different): denied. Otherwise logged | Same |

Additional rules for these cases:

- An optional UID never clears a device registration. A required UID that
  fails with a device-authentication error keeps the registration inside the
  5-minute replication window and clears it after.
- Duplicate-GID detection only sees one user's own groups. A group dropped for
  a name collision, or two different groups with the same GID, lose the GID.
  Other users and other hosts are not checked. `authctl` is the final check.
- After a GID lookup failure, an ambiguous cached GID denies only with force.
  This is the unavailable path, not the not-provided path.
- The broker saves credentials before the lookup only when device registration
  is enabled and the device is registered. Registration cannot be undone. A
  failed first login can leave a `token.json` with registration data and no
  groups or UID. This is a known limitation for `entra_auth`; device-code
  logins no longer use such a snapshot as a fallback.
- Cached IDs are valid only for the attribute names they were read from. On
  login the broker drops IDs whose recorded name differs from the configuration
  and clears the mismatched names in memory. It does not rewrite `token.json`
  on load, so the old values stay on disk until the next successful login
  stores the cache. Check that `UnixAttributeNames` matches `broker.conf`
  before you apply cached values.

## Cache and authd response

The authoritative cache is the provider-ID token path under the broker data
directory. A compatibility username path may exist during migration. The
cache directory uses mode `0700` and `token.json` uses mode `0600`. The cached
`UserInfo` stores `uid`, and for each group `name`, `ugid`, and `gid`.

Before returning the successful authentication result to authd, the broker
makes a copy of the user information and removes `uid` and every remote `gid`
from that copy. The cached copy stays enriched. This keeps authd's normal
local ID allocation unchanged. Groups named with `linux-` are local mappings:
they have an empty `ugid` and no remote `gid`.

## Applying cached values

To apply cached values, use `authctl`. These commands do not check which
attribute names produced the cached values. See the
[configuration how-to](../howto/configure-entra-unix-ids) for the commands and
safe procedure.

When a cached UID is present, set the user's UID and then the GID of the
user's private group to that same value before applying remote group GIDs.
Skip local groups and groups without a cached GID. `authctl` is the final
check for local and authd database conflicts.

## Limitations

Automatic application of Entra UID/GID values during login is not part of this
feature. In particular, it does not:

- Send UID/GID as authoritative IDs in the authd login payload.
- Change authd's core user model to represent an optional provider UID.
- Replace an automatically allocated UID/GID during user creation.
- Terminate and require a second SSH login after an ID changes.

These behaviors are outside the current feature.
