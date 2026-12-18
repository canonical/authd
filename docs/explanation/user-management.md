---
myst:
    html_meta:
        "description lang=en":
            "The recommended way to manage users with authd is with the dedicated authctl tool."
---

(explanation::user-management)=
# User management with authd

authd is packaged with a Name Service Switch (NSS) module that allows
applications on the system to query authd-managed users and groups through
standard Linux user and group lookup interfaces. For administrators managing
users and groups, authd provides the `authctl` tool.

Other tools for managing Linux users, which rely on local files, may be
incompatible with authd. This page provides a brief explanation of how user
management works on authd and why `authctl` is the recommended tool for managing
users.

## Tools that modify `/etc/passwd` or `/etc/group` may not work

In Linux systems, `/etc/passwd` stores user account information required during
login, while `/etc/group` defines groups to which users belong.

Information about users managed by authd, and their remote groups, never need
to be written to `/etc/passwd` or `/etc/group`. For this reason, common tools
like `usermod`, `userdel`, and `groupmod`, which modify these files directly,
may not work consistently for authd-managed users.

Similarly, scripts or software that query `/etc/passwd` to get the home
directory of `<user>` by their ID will fail for authd-managed users. This also
applies to `/etc/group` for remote groups (groups from the identity provider
that aren't mapped to a local group).

```{admonition} Local and remote groups
:class: note
Groups from the identity provider can be mapped into local Linux groups for the
user. See the [group and privilege management
reference](reference::group-management) for details.
```

## authd provides an NSS module to get user information

Linux systems can resolve user and group information through NSS.
This enables administrators to specify which sources to query for information,
such as user account details.

authd's NSS module gets information from its local database of the identity
provider's users and groups. This is discussed in the [overview of authd's
architecture](explanation::authd-architecture).

authd keeps a user's Unix username stable when their username in the identity
provider changes. It stores the current provider username as a login alias.
Once authd learns the alias, NSS resolves both names to the same Unix account.
Users can log in with either their stable Unix username or their provider alias.

For example, with [short Unix names](ref::config-short-usernames) enabled,
`alice@example.com` signs in once to create the Unix account `alice`.
After that, `getent passwd alice` and `getent passwd alice@example.com` return
the same account.

```{note}
For SSH login through authd on Ubuntu 24.04, use the Unix username. On Ubuntu
26.04, login with an alias that differs from the Unix username requires OpenSSH
`1:10.2p1-2ubuntu3.7` or later.
```

authd learns a changed provider username when the identity provider returns the
new name after authentication. Use an online method such as device code or QR
code login if password authentication still sends a name the provider no longer
recognizes. An offline login cannot discover a new name.

On Ubuntu 26.04 with the required OpenSSH package (see the note above), the
first SSH connection using a provider alias that authd has not learned yet can
fail even when authentication succeeds. Authd stores the alias during that
attempt, but OpenSSH already looked up the account before the alias was stored.
Start a new SSH connection and try again, or log in with the existing Unix
username first. This is separate from the reconnect required when short Unix
usernames are enabled, and from Ubuntu 24.04 where SSH requires the Unix
username.

Provider usernames must be unique across all configured brokers on the machine.

The [OIDC subject identifier](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)
identifies an account within its issuer. Microsoft Entra uses the
[object ID within the tenant](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference#use-claims-to-reliably-identify-a-user).
Plan to migrate account and owner bindings before switching an existing broker
to a different issuer or tenant, or to a client that receives different
subject IDs. A matching username does not prove that the accounts are the same.

```{admonition} Version requirement
:class: note
Keeping the same Unix account after a provider username change requires
authd 0.8.0 or later and broker 0.6.0 or later.
Before changing a provider username, log in online with these versions so authd
can record the provider's stable account ID.
```

Use the Unix username in name-based configuration such as `sudoers` and
`/etc/group`. OpenSSH splits `AllowUsers` patterns on `@` as `user@host`; this
affects email-shaped Unix usernames as well as provider aliases. `Match User`
only applies settings to matching users and is not an allowlist on its own.
See `sshd_config(5)` for options that restrict which users can log in.

## authd provides the authctl tool for managing users

For authd-managed users and groups, you can use [`authctl`](reference::cli), a
dedicated command-line tool for user management. [Read the `authctl` CLI
reference](reference::cli).

`authctl` supports operations including locking users, deleting users, and
modifying user home directories. An administrator can use
[`authctl user set-name`](../reference/cli/authctl_user_set-name.md) to rename
an existing Unix account without moving its home directory. Its provider
username is still used to contact the identity provider, but after a manual
rename the user must sign in with the new Unix name. Do not downgrade authd
past this release after renaming accounts, as older versions ignore the local
override flag and expose the retired provider username as a login alias again.

Group membership and privileges are managed through the identity provider, as
described in the [group and privilege management guide](reference::group-management).

## Further reading

* [System databases and NSS in the GNU C library manual](https://sourceware.org/glibc/manual/latest/html_mono/libc.html#Name-Service-Switch)
* [authctl CLI reference documentation](reference::cli)
* [Group and privilege management with authd](reference::group-management)
* [How-to guides on authd user management](howto::user-management)
