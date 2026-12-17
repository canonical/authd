---
myst:
  html_meta:
    "description lang=en": "Configure authd and its identity brokers to enable
    authentication of Ubuntu devices with multiple cloud identity providers,
    including Google IAM, Microsoft Entra ID, and Keycloak."
---

(ref::config)=
# Configure authd for identity providers

This guide shows how to configure identity brokers to support authentication of
Ubuntu devices with authd and your chosen identity provider.

```{admonition} Logging in multiple users with authd
:class: tip
By default, the first user to authenticate and log in to a machine becomes the
"owner" and only they are allowed to log in.

For other authenticated users to log in, they must first be added as an
"allowed user".

The steps you need to follow when allowing more users are outlined in
[configure allowed users](ref::config-allowed-users) on the current page.

```

## Broker discovery

Copy the `.conf` file from the broker snap to the directory used to declare
which brokers are available on the system:

:::::{tab-set}
:sync-group: broker

::::{tab-item} Microsoft Entra ID
:sync: msentraid

```shell
sudo cp /snap/authd-msentraid/current/conf/authd/msentraid.conf /etc/authd/brokers.d/
```

::::

::::{tab-item} Google IAM
:sync: google

```shell
sudo cp /snap/authd-google/current/conf/authd/google.conf /etc/authd/brokers.d/
```

::::

::::{tab-item} Keycloak
:sync: keycloak

```shell
sudo cp /snap/authd-oidc/current/conf/authd/oidc.conf /etc/authd/brokers.d/
```

::::
:::::

```{note}
Several brokers can be enabled at the same time.
```

## Application registration

This section demonstrates registering an OAuth 2.0 application that your chosen
broker can then use to authenticate users.

:::::{tab-set}
:sync-group: broker

::::{tab-item} Microsoft Entra ID
:sync: msentraid

Register a new application in the Microsoft Entra admin center. To register a 
new application, select the menu {menuselection}`Entra ID --> App registrations`:

![Menu showing selection of App registrations under Applications.](../assets/entraid-app-registration.png)

Then {guilabel}`New registration`:

![User interface showing selection of New registration in App registrations.](../assets/entraid-new-registration.png)

Choose a name for the application, for example "Ubuntu authd", and the
appropriate account type for your use case. Then click on {guilabel}`Register`
to create the application.

Once registered, note the {guilabel}`Application (client) ID` and the
{guilabel}`Directory (tenant) ID`. These IDs correspond to the `<CLIENT_ID>` and
`<ISSUER_ID>`, respectively, which are used in the next section.

In {menuselection}`Manage --> API permissions`, set the following **Microsoft
Graph** permissions:

![Configuration screen for Microsoft Graph permissions.](../assets/entraid-graph-permissions.png)

Ensure the API permission type is set to **Delegated** for each permission.

The {guilabel}`GroupMember.Read.All` permission needs admin consent. Click on
{guilabel}`Grant admin consent for <TENANT_NAME>` to provide this consent.

If you plan to use the [device code flow](ref::config-device-code-flow), you also need to allow public client
flows. In {menuselection}`Manage --> Authentication (Preview) --> Settings`,
ensure that {guilabel}`Allow public client flows` is set to **Enabled**. This
isn't required if only the Entra authentication flow is used, since it
authenticates through the Microsoft Broker App.

[The Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)
provides detailed instructions for registering an application with the Microsoft
identity platform.

### Redirect URI

If you plan to use the device registration feature (see [configure device
registration](#configure-device-registration)), you need to configure a redirect
URI for the application. Go to {menuselection}`Manage --> Authentication
(Preview)`, click on {guilabel}`Add Redirect URI`, then choose {guilabel}`Mobile
and desktop applications` and select the following URI:

```
https://login.microsoftonline.com/common/oauth2/nativeclient
```

::::

::::{tab-item} Google IAM
:sync: google

To register a new application in Google IAM, go to the [Credentials page](https://console.cloud.google.com/apis/credentials).

Click {menuselection}`Create credentials --> OAuth client ID`.

![Menu showing selection of Create credentials > OAuth client ID.](../assets/google-app-registration.png)

Select the {guilabel}`TVs and Limited Input devices` application type.

![Menu showing app type.](../assets/google-choose-app-type.png)

Name your OAuth 2.0 client and click {guilabel}`Create`.

Your app's `Client ID` and `Client secret` will be shown on the page, store them
somewhere as you will need them in the next step.

![Screen showing app credentials.](../assets/google-app-credentials.png)

For more detailed information please refer to the [OAuth 2.0 for TV and
Limited-Input Device Applications documentation](https://developers.google.com/identity/protocols/oauth2/limited-input-device).


::::

::::{tab-item} Keycloak
:sync: keycloak

Register a new client in Keycloak. Go to {menuselection}`Manage --> Clients` and
create the client.

![Create client button being clicked.](../assets/keycloak-create-client.png)

Configure the client as follows:

1. General settings
    * Set the client type to {guilabel}`OpenID Connect`.
    * Pick a valid client ID, for example, `ubuntu-authd`.
      This corresponds to the `<CLIENT_ID>` which is used in the next section.
2. Capability config
    * (Optional) Enable client authentication
    * Enable the {guilabel}`OAuth 2.0 Device Authorization Grant` authentication
      flow.
3. Login settings
   * No need to change anything here.

Finally, click on {guilabel}`Save` to create the client.

If you enabled client authentication, find the client secret in the
{guilabel}`Credentials` tab. This corresponds to the `<CLIENT_SECRET>` in the
next section.

```{admonition} Set email addresses for users
:class: tip
Make sure that all users who should be able to log in through this broker have
an email address configured in Keycloak.
```

::::
:::::


## Broker configuration

Now we can configure the broker. Note that different brokers can require
different configuration data.

:::::{tab-set}
:sync-group: broker

::::{tab-item} Microsoft Entra ID
:sync: msentraid

To configure Entra ID, edit  `/var/snap/authd-msentraid/current/broker.conf`:

```ini
[oidc]
issuer = https://login.microsoftonline.com/<ISSUER_ID>/v2.0
client_id = <CLIENT_ID>
```
::::

::::{tab-item} Google IAM
:sync: google

To configure Google IAM, edit  `/var/snap/authd-google/current/broker.conf`:

```ini
[oidc]
issuer = https://accounts.google.com
client_id = <CLIENT_ID>
client_secret = <CLIENT_SECRET>
```
::::

::::{tab-item} Keycloak
:sync: keycloak

To configure the authd-oidc broker for Keycloak, edit
`/var/snap/authd-oidc/current/broker.conf`:

```ini
[oidc]
issuer = https://<host>/realms/<realm-name>
client_id = <CLIENT_ID>
```

If you enabled client authentication, you also need to add the client secret:

```ini
client_secret = <CLIENT_SECRET>
```

::::
:::::

(ref::config-force-provider-auth)=
## Force remote access check with the identity provider

By default, remote authentication with the identity provider only happens if
there is a working internet connection and the provider is reachable during
login.

To ensure that user access permissions are always checked with the identity
provider during login, even when the provider is unreachable, enable the check
as follows:

```ini
[oidc]
...
force_access_check_with_provider = true
```

This check works by forcing a token refresh during login, which fails if the
user does not have the necessary permissions in the identity provider.

```{warning}
In some cases, forcing the access check may prevent login, such as when there are network issues.
```

Additional information on the forced access check is provided in the [security
overview](ref::force-auth-security).

(ref::config-allowed-users)=
## Configure allowed users

The users who are allowed to log in (after successfully authenticating via the
identity provider) are configured in the `users` section of the
`/var/snap/authd-<broker_name>/current/broker.conf` file:

```ini
[users]
## 'allowed_users' specifies the users who are permitted to log in after
## successfully authenticating with the Identity Provider.
## Values are separated by commas. Supported values:
## - 'OWNER': Grants access to the user specified in the 'owner' option
##            (see below). This is the default.
## - 'ALL': Grants access to all users who successfully authenticate
##          with the Identity Provider.
## - <username>: Grants access to specific additional users
##               (e.g. user1@example.com).
## Example: allowed_users = OWNER,user1@example.com,admin@example.com
#allowed_users = OWNER

## 'owner' specifies the user assigned the owner role. This user is
## permitted to log in if 'OWNER' is included in the 'allowed_users'
## option.
##
## After verifying the owner with the identity provider, the broker can
## replace the name with 'provider-id:<ID>' and keep the name in a comment.
## The same account then remains the owner if its username changes.
##
## If this option is left unset, the first user to successfully log in
## via this broker will automatically be assigned the owner role. A
## drop-in configuration file will be created in broker.conf.d/ to set
## the 'owner' option.
##
## To disable automatic assignment, you can either:
## 1. Explicitly set this option to an empty value (e.g. owner = "")
## 2. Remove 'OWNER' from the 'allowed_users' option
##
## Example: owner = user2@example.com
#owner =
```

By default, the first person to log in to the machine is automatically
registered as the owner. If you wish to override this behavior then specify a
list of allowed users with the `allowed_users` option, while omitting the
`OWNER` keyword:

```text
allowed_users = person1@email.com,person2@email.com
```

Usernames in `allowed_users` are the usernames from your identity provider.
Update these entries if those usernames change.

To choose the owner instead of assigning the first user to log in, set `owner`:

```text
owner = your@email.com
```

To leave the owner role unassigned and disable automatic assignment, set
`owner` to an empty value:

```text
owner = ""
```

### Verify the owner binding before renaming the account

Have the owner authenticate directly with the identity provider, for example
using a device code or QR code. Check that the effective `owner` setting now
contains `provider-id:<ID>` for that account. Look in `broker.conf` and
`broker.conf.d/`: drop-ins override `broker.conf`, and later filenames override
earlier ones. The `# Owner name when bound:` comment records the username at the
time of binding.

An offline login, a password change that uses cached identity data, or a
refresh that reuses a cached ID token does not bind an existing named owner.
That refresh does not log a warning either. If `owner` still contains a
username after an online login, check the broker logs for a binding warning.
The broker leaves
the original file in place if it cannot update it without changing file access
or effective settings. If you know the stable ID that the provider returns to
this broker, you can set `owner` to `provider-id:<ID>` yourself. Check that the
binding is in place before renaming the account.

### Change the owner

Set `owner` to the replacement owner's provider username in the file that
defines it. If the current owner was registered automatically, add the
replacement in a later drop-in, such as `broker.conf.d/99-owner.conf`:

```ini
[users]
owner = """new-owner@example.com"""
```

Restart the broker and have the new owner sign in. Verify the new binding
before removing `broker.conf.d/20-owner-autoregistration.conf`. If you remove
the automatic drop-in while `OWNER` is allowed and `owner` is unset, the next
user to sign in can become the owner.

(ref::owner-broker-rollback)=
### Roll back to a broker that uses owner names

Older brokers may not understand `provider-id:`. Before switching to one,
keep a local administrator session open and back up the broker configuration.
If the owner was renamed at the identity provider, have them sign in online
before downgrading so authd stores the new provider username. Then replace the
effective `owner` value with the owner's current provider username (triple-quoted
with `"""` if it contains `#`, `;`, or a trailing `\`), rather than the old name
in the binding comment. After switching, confirm that the older broker uses the
name and the owner can sign in.

(ref::config-home-base-dir)=

## Configure the home directory location

By default, home directories for new authd users are created under `/home`, in
the format `/home/<username>`.

You can change the base directory for new users' home directories with the
`home_base_dir` option in the `users` section of the broker configuration file:

```ini
[users]
## The directory where home directories are created when users log in for the first time.
## Paths are created in the format <home_base_dir>/<username>
home_base_dir = /home
```

:::{note}
Changing the base directory only affects users logging in for the first time.
:::

(ref::config-user-groups)=

## Configure user groups

Some brokers support adding users to groups that are configured in the identity
provider.
Group membership can be used to manage user privileges, including **sudo** and
**docker** rights.

> See the [group management reference](reference::group-management) for more details.

In addition, you can configure extra groups for authd users.
On login, the users are added to these groups automatically.
Specify any extra groups in the `users` section of the broker
configuration file:

```ini
[users]
## A comma-separated list of local groups which authd users will be
## added to upon login.
## Example: extra_groups = users
#extra_groups =
```

There is also an `owner_extra_groups` option for specifying additional local
groups, to which only the user with the [owner role](#configure-allowed-users)
is added:

```ini
## Like 'extra_groups', but only the user assigned the owner role
## will be added to these groups.
## Example: owner_extra_groups = sudo,lpadmin
#owner_extra_groups =
```

(ref::device-registration)=
## Configure device registration

:::::{tab-set}
:sync-group: broker

::::{tab-item} Microsoft Entra ID
:sync: msentraid

When using the Microsoft Entra ID broker, you can enable automatic device
registration, which allows administrators to manage registered devices in the
Microsoft Entra admin center.

Automatic device registration can be enabled with the `register_device`
option in the `msentraid` section of the broker configuration file:

```ini
[msentraid]
## Enable automatic device registration with Microsoft Entra ID
## when a user logs in through this broker.
##
## If set to true, authd will attempt to register the local machine
## as a device in Entra ID upon successful login.
##
## If set to false (the default), device registration will be skipped.
#register_device = false
```

```{admonition} Changing this option forces re-authentication
:class: note
When changing this option, users are forced to re-authenticate on the next
login.
```

```{admonition} Set the redirect URI
:class: tip
Make sure that the application in the Microsoft Entra admin center has a
redirect URI configured as described in [Redirect URI](#redirect-uri).
```
::::

::::{tab-item} Google IAM
:sync: google

The Google IAM broker does not support device registration.
::::

::::{tab-item} Keycloak
:sync: keycloak

The authd-oidc broker does not support device registration.
::::
:::::

(ref::config-auth-flows)=

## Configure authentication flows

:::::{tab-set}
:sync-group: broker

::::{tab-item} Microsoft Entra ID
:sync: msentraid

The `[flows]` section of the broker configuration file controls which
authentication flows are offered to the user at login.

### Entra authentication flow

If `entra_auth` is omitted, it follows the `register_device` setting: it is
enabled when device registration is enabled and disabled otherwise. New Entra
broker configurations explicitly set `entra_auth = false`. After enabling
device registration or configuring a client secret, enable the flow explicitly:

```ini
[flows]
entra_auth = true
```

When `entra_auth` is enabled, users can sign in with their Entra ID password
followed by an MFA challenge, such as a number-matching prompt or a one-time
code, or use a passwordless method instead, such as a FIDO2 security key or
passwordless sign-in in the Microsoft Authenticator app.

When a local security key cannot complete a FIDO2 challenge, authd can fall back
to Entra ID password authentication if the account supports it.

```{admonition} Local password after a passwordless login
:class: note
Users who log in without entering their Entra ID password are asked to create a
local password at the end of their first login. Only a salted hash of
this password is stored for subsequent offline logins.
```

> See [Authentication flows](/reference/authentication-flows) for a full
> description of the sign-in steps and their requirements.

(ref::config-device-code-flow)=

### Device code flow

The `device_code` flow is enabled by default. When it is enabled, the user is
presented with a device code and a URL to visit in a browser to complete
authentication. This is the standard OAuth 2.0 Device Authorization Grant flow.

At least one authentication flow must be enabled. A configuration that
explicitly disables both flows is invalid, and the broker fails to start.
::::

::::{tab-item} Google IAM
:sync: google

The Google IAM broker only supports the device code flow, where the user visits a URL
and enters a code to complete authentication.
::::

::::{tab-item} Keycloak
:sync: keycloak

The authd-oidc broker only supports the device code flow, where the user visits a URL
and enters a code to complete authentication.
::::
:::::

## Restart the broker

When a configuration file is added you have to restart authd:

```shell
sudo systemctl restart authd
```

When the configuration of a broker is updated, you also have to restart the
broker:

:::::{tab-set}
:sync-group: broker

::::{tab-item} Microsoft Entra ID
:sync: msentraid

On Ubuntu 26.04 or later, you can restart the broker and print its logs with:

```shell
sudo systemctl restart -v snap.authd-msentraid.authd-msentraid.service
```

On earlier Ubuntu versions, use:

```shell
sudo systemctl restart snap.authd-msentraid.authd-msentraid.service
sudo systemctl status snap.authd-msentraid.authd-msentraid.service
```

::::

::::{tab-item} Google IAM
:sync: google

On Ubuntu 26.04 or later, you can restart the broker and print its logs with:

```shell
sudo systemctl restart -v snap.authd-google.authd-google.service
```

On earlier Ubuntu versions, use:

```shell
sudo systemctl restart snap.authd-google.authd-google.service
sudo systemctl status snap.authd-google.authd-google.service
```

::::

::::{tab-item} Keycloak
:sync: keycloak

On Ubuntu 26.04 or later, you can restart the broker and print its logs with:

```shell
sudo systemctl restart -v snap.authd-oidc.authd-oidc.service
```

On earlier Ubuntu versions, use:

```shell
sudo systemctl restart snap.authd-oidc.authd-oidc.service
sudo systemctl status snap.authd-oidc.authd-oidc.service
```

::::
:::::

## Configure login timeout

By default on Ubuntu, the login timeout is 60s.

This may be too brief for a device code flow authentication.

It can be modified by changing the value of `LOGIN_TIMEOUT` in `/etc/login.defs`.

## Configure the authd service

The authd service is configured in `/etc/authd/authd.yaml`.

(ref::config-short-usernames)=
### Use short Unix names for new users

Set `use_short_usernames` to `true` in `/etc/authd/authd.yaml` and restart
`authd.service` to omit the domain from new Unix usernames. For example, a user
who first signs in as `alice@example.com` gets the Unix name `alice` and, with
the default broker settings, the home directory `/home/alice`. If the home
directory reported by the broker ends with the full provider username, authd
shortens that final path segment too: `/home/alice@example.com` becomes
`/home/alice`, and `/data/users/alice@example.com` becomes `/data/users/alice`.

The first login needs the full provider name (`user@domain`). For a remote
broker, a first-time login without `@` is rejected before authd contacts the
broker, so do not enable this option for brokers that issue domainless
usernames. After that, both names resolve to the same account. If the short
name is taken by another user, login alias, or group, or if the proposed
short home directory is already assigned or exists on disk, authd uses the
full name for the new account instead.

If the first authentication is over SSH, finish enrollment with the full
provider name, then connect again with the short Unix name. OpenSSH looks up
the account before authentication, so the first connection cannot use the
new name and home directory. On Ubuntu 24.04, continue using the Unix name for
SSH. See [User management](explanation::user-management)
for the OpenSSH version required to use an already known alias on Ubuntu 26.04.

If `/etc/ssh/sshd_config` or `/etc/ssh/sshd_config.d/` uses `Match User`
patterns such as `Match User *@example.com` for `KbdInteractiveAuthentication`
or `PubkeyAuthentication`, update those rules before enabling short names.
Short usernames do not contain `@`, so domain-only patterns will neither
enable PAM keyboard-interactive login nor enforce SSH key restrictions for
them.

Changing this setting does not rename existing accounts or move their home
directories. To rename an existing account, use
[`authctl user set-name`](../reference/cli/authctl_user_set-name.md) (note that
manually renamed accounts accept only the new Unix name, unlike newly created
short accounts which accept both names). To keep short names working, do not
downgrade past support for [provider login aliases](explanation::user-management).

(ref::config-pwquality)=
## Configure password quality

You can change authd's local password policy to ensure that users always set
strong passwords.

If your mobile device management (MDM) solution includes a compliance check for
the passwords of authd users, you may also need to configure authd's password
policy so that it matches that of the MDM.

authd depends on the `libpwquality` library, which supports configuring password
quality.

```{note}
This policy applies only to local passwords created or changed through authd.
To reject weak Entra ID passwords, configure the tenant password policy. See
[Cached Entra ID passwords](ref::cached-entra-passwords) in the security
overview.
```

To configure the local password policy for authd, create a drop file in
`/etc/security/pwquality.conf.d/`.
This will override the default values in `/etc/security/pwquality.conf`.

First, create a directory for the custom configuration file:

```shell
sudo mkdir -p /etc/security/pwquality.conf.d/
```

Then edit the file to add your settings.

```shell
sudoedit /etc/security/pwquality.conf.d/99_custom-options.conf
```

For example, if your policy requires that passwords have a 14 character minimum,
edit the drop file to set the value for `minlen`:

```{code-block} diff
:caption: /etc/security/pwquality.conf.d/99_custom-options.conf
# This file overrides the defaults set in /etc/security/pwquality.conf
# Refer to the pwquality file for additional configuration options.
# Minimum acceptable size for the new password (plus one if
# credits are not disabled which is the default). (See pam_cracklib manual.)
# Cannot be set to lower value than 6 (default is 8).
minlen = 14
```

> The [man pages](https://manpages.ubuntu.com/manpages/noble/man5/pwquality.conf.5.html)
provide a full list of configuration options for the libpwquality library.
