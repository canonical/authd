## authctl user set-name

Rename a user managed by authd

### Synopsis

Rename a user managed by authd to a new username.

The new username must be unique. The command must be run as root.

The home directory path remains unchanged to avoid potential data loss and
permission issues. To move it, run "authctl user set-home <new-name> <path>"
after the rename. The new path must be unused and on the same filesystem; a
failed move does not undo the rename.

The user's private group is renamed along with the user, because authd names
private groups after the user they belong to.

The new username is kept across logins: authd remembers that it was set
locally, so the broker does not restore the username reported by the identity
provider. The user must log in with the new username from now on.

Only users that authd identifies by a stable provider ID can be renamed,
because that ID is what ties the new name to the account. Users stored before
authd started recording it get one on their next login with a broker that
provides it.

The user must not have any active processes when renaming.

Name-keyed entries in /etc/subuid or /etc/subgid also block the rename;
update or remove them first.

```
authctl user set-name <old-name> <new-name> [flags]
```

### Examples

```
  # Rename user "alice" to "alice-new"
  authctl user set-name alice alice-new
```

### Options

```
  -h, --help   help for set-name
```

### SEE ALSO

* [authctl user](authctl_user.md)	 - Commands related to users

