*** Settings ***
Resource         resources/utils.resource
Resource         resources/authd.resource
Resource         resources/broker.resource

# Test Tags    robot:exit-on-failure
Test Setup       Test Setup
Test Teardown    utils.Test Teardown


*** Variables ***
${username}          %{E2E_USER}
${local_password}    qwer1234
${unix_username}     authd-e2e-unix@example.com
${session_file}      /tmp/authd-ssh-provider-username


*** Test Cases ***
Test login with SSH
    [Documentation]    The first SSH login uses device code. Later logins use the
    ...    cached local password.
    ...
    ...    On first login, the broker handles names matching
    ...    ``ssh_allowed_suffixes_first_auth``. The test allows the E2E account.
    ...
    ...    The first login uses ``ssh <user>@localhost`` for device-code flow, sets
    ...    a local password, and checks account setup. A later SSH login uses that
    ...    password.
    ...
    ...    SSH uses keyboard-interactive PAM and prompts with "Choose your provider:",
    ...    "Choose action:", and "Create a local password:". This differs from the
    ...    CLI terminal UI, so SSH needs separate coverage.

    # Log in with local user
    Log In

    # Log in with remote user with device code flow through SSH
    Open Terminal
    Log In With Remote User Through SSH: QR Code    ${username}    ${local_password}
    # Check remote user is properly added to the system
    Check If User Was Added Properly    ${username}
    Log Out From SSH Session
    Close Focused Window

    # Log in with remote user with local password through SSH
    Open Terminal
    Log In With Remote User Through SSH: Local Password    ${username}    ${local_password}

Test first SSH login keeps reserved IDs across authd restart
    [Documentation]    A pending first-time SSH connection keeps its UID and GID
    ...    across an authd service restart.
    ...
    ...    Pause at provider selection, then restart ``authd.service`` without
    ...    closing SSH. Check that systemd preserves its descriptor count and
    ...    that NSS still returns the same reservation. Cancel the original SSH
    ...    prompt and check that systemd releases the pending descriptors.
    ...
    ...    Read the reserved UID from the journal, then query NSS by ID.
    ...    A name lookup from ``getent`` does not request pre-authentication
    ...    when its parent is ``sshd-session`` rather than ``sshd``.
    ...
    ...    This exercises ``FileDescriptorStorePreserve=yes`` and
    ...    ``NFileDescriptorStore`` with real systemd, not a descriptor-store mock.
    ...    The broker allows the E2E account through
    ...    ``ssh_allowed_suffixes_first_auth``.
    Log In
    Open Terminal
    ${initial_count} =    Get Authd Descriptor Count
    Start Log In With Remote User Through SSH: QR Code    ${username}
    Match Text    Choose your provider:    120
    ${pending_count} =    Get Authd Descriptor Count
    Should Be True    int($pending_count) > int($initial_count)
    ${reserved_uid} =    Get Reserved UID    ${username}
    ${reserved_entry} =    SSH.Execute    getent passwd ${reserved_uid}
    ${fields} =    Split String    ${reserved_entry}    :
    Should Be Equal    ${fields}[3]    ${reserved_uid}
    Should Be Equal    ${fields}[4]    ${username}

    SSH.Execute    systemctl restart authd.service
    Check Authd Descriptor Count    ${pending_count}
    ${restored_entry} =    SSH.Execute    getent passwd ${reserved_uid}
    Should Be Equal    ${restored_entry}    ${reserved_entry}

    Hid.Keys Combo    Control_L    c
    Wait For Authd Descriptor Count    ${initial_count}

Test SSH provider username keeps the Unix identity
    [Documentation]    SSH keeps the stable Unix identity when the provider name
    ...    differs, using the real NSS module and OpenSSH server.
    ...
    ...    The preloaded PAM integration tests give every fake user the same UID.
    ...    They cannot check Ubuntu sshd's UID check when PAM changes ``PAM_USER``.
    ...    This test uses the installed OpenSSH server and NSS module on each
    ...    release. It logs the package versions because OpenSSH updates can
    ...    change whether a username change is accepted.
    ...
    ...    Register the real IdP account, then change only its stored Unix name
    ...    while authd is stopped. This models a provider username change without
    ...    changing the shared IdP account. The provider ID, UID and home stay
    ...    unchanged. Both names must resolve to the same NSS entry.
    ...
    ...    Ubuntu 24.04 must deny provider aliases, including retries on the same
    ...    connection. A fresh login with the Unix name must still work. On other
    ...    releases, use the alias only if the installed OpenSSH compares account
    ...    UIDs. Successful sessions must use the stored Unix name, UID and home,
    ...    and create files owned by that UID.
    ...    The fixture Unix name matches the VM's email-style SSH user rule.
    ...    ``allowed_users = ALL`` isolates these checks from owner-name policy.

    Prepare SSH User With A Distinct Unix Username
    Both SSH Login Names Resolve To The Unix Account
    Log In Using The Supported SSH Name
    Verify The SSH Session Uses The Unix Account
    Log Out From SSH Session

Test SSH stale connections cannot change the Unix identity
    [Documentation]    Overlapping SSH connections must not use a temporary UID
    ...    after authentication selects an existing Unix account.
    ...
    ...    Register a real IdP account and give it a distinct Unix name. Replace
    ...    its stored alias with an old one to model a provider rename that authd
    ...    has not learned yet. Two real SSH clients reach their password prompts
    ...    before either authenticates, so both retain the same temporary NSS
    ...    identity. Completing the first login must not let the second use that
    ...    stale UID, including a retry on the second connection.
    ...
    ...    Then restart authd while a correctly authenticated Unix-name session
    ...    remains open. Check the live session's UID, GID, home, groups and file
    ...    owner after the restart. Check that a new connection handles the
    ...    unknown alias safely and fresh Unix-name logins still work. Fresh
    ...    known-alias logins are denied on 24.04 and allowed when the installed
    ...    OpenSSH on other releases compares account UIDs.
    ...
    ...    The helper uses sockets to hold password prompts, not fixed sleeps.
    ...    Session identities come from the real NSS module, PAM and OpenSSH server.
    ...    Temporary UIDs come from the current authd invocation's journal.
    ...    ``allowed_users = ALL`` isolates these checks from owner-name policy.
    ...    First-time Unix accounts need separate restart/UID-lifetime coverage.

    Prepare SSH User With A Distinct Unix Username
    Check Overlapping SSH Logins And Restart


*** Keywords ***
Test Setup
    utils.Test Setup    snapshot=%{BROKER}-installed
    Change Broker Configuration    ssh_allowed_suffixes_first_auth    %{E2E_USER}

Get Reserved UID
    [Arguments]    ${username}
    ${journal} =    SSH.Execute
    ...    journalctl -b -u authd.service --no-pager -o cat --grep='Added temporary record for user '
    ${escaped_username} =    Regexp Escape    ${username}
    ${reserved_uid} =    StringUtils.First Match
    ...    Added temporary record for user "${escaped_username}" with UID ([0-9]+)
    ...    ${journal}
    RETURN    ${reserved_uid}

Prepare SSH User With A Distinct Unix Username
    ${versions}=    SSH.Execute    dpkg-query -W authd openssh-server
    Log    ${versions}
    Log In
    Open Terminal
    Log In With Remote User Through SSH: QR Code    ${username}    ${local_password}
    Check If User Was Added Properly    ${username}
    Log Out From SSH Session
    Close Focused Window
    ${uid}=    SSH.Execute    id -u ${username}
    VAR    ${uid} =    ${uid}    scope=TEST
    ${home}=    SSH.Execute    getent passwd ${username} | cut -d: -f6
    Should Not Be Empty    ${home}
    VAR    ${home} =    ${home}    scope=TEST
    SSH.Execute    loginctl terminate-user ${username} || test -z "$(pgrep -u ${uid})"
    Wait Until Keyword Succeeds    30s    1s    SSH.Execute    test -z "$(pgrep -u ${uid})"
    Change Broker Configuration    allowed_users    ALL
    Give Account A Distinct Unix Username

Give Account A Distinct Unix Username
    [Documentation]    Model an account whose provider name changed without
    ...    renaming the real IdP account. Keep its UID, home and provider binding.
    ${driver_dir} =    SSH.Execute    mktemp -d
    TRY
        SSH.Copy To VM    ${CURDIR}/../resources/ssh_pre_auth.py    ${driver_dir}/ssh_pre_auth.py
        ${alias_policy} =    SSH.Execute    python3 ${driver_dir}/ssh_pre_auth.py alias-login-policy
        VAR    ${ssh_alias_policy} =    ${alias_policy}    scope=TEST
        SSH.Execute
        ...    python3 ${driver_dir}/ssh_pre_auth.py set-unix-name '${unix_username}' '${username.lower()}'
    FINALLY
        SSH.Execute    rm -f ${driver_dir}/ssh_pre_auth.py && rmdir ${driver_dir}
    END

Both SSH Login Names Resolve To The Unix Account
    ${provider_entry} =    SSH.Execute    getent passwd ${username}
    ${unix_entry} =    SSH.Execute    getent passwd ${unix_username}
    Should Be Equal    ${provider_entry}    ${unix_entry}
    Should Start With    ${unix_entry}    ${unix_username}:x:${uid}:
    ${nss_entry} =    SSH.Execute    getent -s authd passwd ${username}
    Should Be Equal    ${nss_entry}    ${unix_entry}
    ${reverse_entry} =    SSH.Execute    getent passwd ${uid}
    Should Be Equal    ${reverse_entry}    ${unix_entry}

Log In Using The Supported SSH Name
    SSH.Execute    test ! -e ${session_file}
    ${login_name} =    Set Variable    ${unix_username}
    IF    $ssh_alias_policy == 'deny'
        Check SSH Provider Alias Is Denied
    ELSE IF    $ssh_alias_policy == 'allow'
        ${login_name} =    Set Variable    ${username}
    ELSE
        Log    Using the Unix name because the installed OpenSSH does not compare account UIDs.
    END
    Open Terminal
    Log In With Remote User Through SSH: Local Password
    ...    ${login_name}    ${local_password}    expected_username=${unix_username}

Verify The SSH Session Uses The Unix Account
    Hid.Type String    umask 077; { id -un; id -u; printf '%s\\n' "$HOME"; } > ${session_file}
    Hid.Keys Combo    Return
    ${expected} =    Catenate    SEPARATOR=\n    ${unix_username}    ${uid}    ${home}
    Wait Until Keyword Succeeds    30s    1s    Check SSH Session Identity    ${expected}

Check SSH Session Identity
    [Arguments]    ${expected}
    ${actual}=    SSH.Execute    cat ${session_file}
    Should Be Equal    ${actual}    ${expected}
    ${owner}=    SSH.Execute    stat -c %u ${session_file}
    Should Be Equal    ${owner}    ${uid}

Check SSH Provider Alias Is Denied
    ${auth_dir}=    SSH.Execute    mktemp -d
    TRY
        SSH.Execute
        ...    printf '%s\\n' '#!/bin/sh' 'printf "%s\\n" "${local_password}"' > ${auth_dir}/askpass && chmod 700 ${auth_dir}/askpass
        FOR    ${attempts}    IN    1    2
            ${cursor}=    SSH.Execute
            ...    journalctl -u authd.service -n 0 --show-cursor | sed -n 's/^-- cursor: //p'
            Should Not Be Empty    ${cursor}
            ${stdout}    ${stderr}    ${status}=    SSH.Execute With Status
            ...    env SSH_ASKPASS=${auth_dir}/askpass SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid --wait ssh -o StrictHostKeyChecking=accept-new -o PreferredAuthentications=keyboard-interactive -o NumberOfPasswordPrompts=${attempts} '${username}@localhost' 'exit 99' </dev/null
            ...    timeout=120
            Should Be Equal As Integers    ${status}    255
            ${journal}=    SSH.Execute
            ...    journalctl --sync && journalctl -u authd.service --after-cursor='${cursor}' -o cat --no-pager
            ${granted}=    Get Count    ${journal}    Authentication result: granted
            Should Be Equal As Integers    ${granted}    ${attempts}
        END
    FINALLY
        SSH.Execute    rm -f ${auth_dir}/askpass && rmdir ${auth_dir}
    END

Check Overlapping SSH Logins And Restart
    ${driver_dir} =    SSH.Execute    mktemp -d
    TRY
        SSH.Copy To VM    ${CURDIR}/../resources/ssh_pre_auth.py    ${driver_dir}/ssh_pre_auth.py
        ${result} =    SSH.Execute
        ...    python3 ${driver_dir}/ssh_pre_auth.py '${username}' '${unix_username}' '${local_password}'
        ...    timeout=300
        Log    ${result}
        Skip If    'Skipping stale alias login checks:' in $result    ${result}
    FINALLY
        SSH.Execute    rm -f ${driver_dir}/ssh_pre_auth.py && rmdir ${driver_dir}
    END
