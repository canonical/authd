*** Settings ***
Documentation    Authd related test resources

Resource         kvm.resource
Resource         ./utils.resource


*** Variables ***
${local_password}    qwer1234
${AUTHD_CFG}         /etc/authd/authd.yaml


*** Keywords ***
Change Authd Configuration
    [Documentation]    Set an existing top-level config key, verify the value, and restart authd.
    [Arguments]    ${config_key}    ${config_value}
    SSH.Execute    sed -i 's|^#*${config_key}:.*|${config_key}: ${config_value}|' ${AUTHD_CFG}
    ${value} =    SSH.Execute    grep '^${config_key}:' ${AUTHD_CFG}
    Should Be Equal    ${value}    ${config_key}: ${config_value}
    SSH.Execute    systemctl restart authd.service

Disable Authd Socket And Service
    SSH.Execute    systemctl mask --now authd.socket
    SSH.Execute    systemctl mask --now authd.service

Get Authd Descriptor Count
    ${count} =    SSH.Execute    systemctl show authd.service -p NFileDescriptorStore --value
    RETURN    ${count}

Get Active Authd Service Invocation ID
    SSH.Execute    systemctl is-active authd.socket
    ${output} =    SSH.Execute    systemctl show authd.service -p ActiveState -p InvocationID
    ${properties} =    Evaluate    dict(line.split("=", 1) for line in $output.splitlines())
    Should Be Equal    ${properties}[ActiveState]    active    authd.service is not active
    Should Not Be Empty    ${properties}[InvocationID]    authd.service has no invocation ID
    RETURN    ${properties}[InvocationID]

Connect To Authd Socket
    SSH.Execute
    ...    python3 -c "import socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect('/run/authd.sock'); s.close()"

Check Authd Restarted
    [Arguments]    ${previous_invocation}    ${transaction_output}    ${require_new_invocation}=${False}
    Should Contain    ${transaction_output}    __AUTHD_STATE__    authd state was not captured
    ${state} =    Evaluate
    ...    dict(line.split("=", 1) for line in $transaction_output.split("__AUTHD_STATE__")[-1].splitlines() if "=" in line)
    Should Be Equal    ${state}[Socket]    active    authd.socket is not active
    Should Be Equal    ${state}[ActiveState]    active    authd.service is not active
    Should Not Be Empty    ${state}[InvocationID]    authd.service has no invocation ID
    ${version_changed} =    Set Variable    ${state}[VersionChanged]
    IF    $require_new_invocation or $version_changed == 'yes'
        Should Not Be Equal    ${state}[InvocationID]    ${previous_invocation}    authd.service did not restart
    ELSE
        Log    authd version did not change; skipping restart check.    level=INFO
    END
    Connect To Authd Socket

Wait For Authd Descriptor Count
    [Arguments]    ${expected}
    Wait Until Keyword Succeeds    30s    1s    Check Authd Descriptor Count    ${expected}

Check Authd Descriptor Count
    [Arguments]    ${expected}
    ${count} =    Get Authd Descriptor Count
    Should Be Equal    ${count}    ${expected}

Change Password
    [Arguments]    ${local_password}    ${new_password}
    Hid.Type String    passwd
    Hid.Keys Combo    Return

    Match Text    regex:Enter\\s*your\\s*(?:local\\s*)?password:    20
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

    Match Text    New password:    20
    Hid.Type String    ${new_password}
    Hid.Keys Combo    Return

    Match Text    Confirm password:    20
    Hid.Type String    ${new_password}
    Hid.Keys Combo    Return

    Match Text    passwd: password updated successfully    20

Try Log In With Remote User
    [Arguments]    ${username}
    Try machinectl login Prompt
    Hid.Type String    ${username}
    Hid.Keys Combo    Return

# Conditional checks

Check That Remote User Has No Available Authentication Modes
    Match Text    Error connecting to provider. Check your network connection.    120

Check That Log In Fails Because Authd Is Disabled
    Match Text    could not connect to unix:///run/authd.sock    120

Check That PAM Unix Prompt Is Shown
    Match Text    Password:    120    confidence=88

Check That Authenticated User Does Not Match Requested User
    [Arguments]    ${requested_user}
    Match Text
    ...    Authentication failure: requested username "${requested_user}" does not match the authenticated username
    ...    120

Check That Remote User Can Run Sudo Commands
    [Arguments]    ${local_password}
    SSH.Execute    echo ${local_password} | sudo -S touch sudo-test.txt
    ${output} =    SSH.Execute    ls -l sudo-test.txt
    Should Contain    ${output}    sudo-test.txt

Check that GNOME keyring is unlocked
    SSH.Execute As Current User    echo '' | secret-tool store --label=test test key

Store Secret In GNOME Keyring
    [Arguments]    ${secret}
    # Storing succeeds only if the keyring is unlocked, so this both seeds a
    # known secret and asserts the keyring is currently unlocked.
    SSH.Execute As Current User
    ...    printf '%s' '${secret}' | secret-tool store --label=e2e-test e2e-test keyring-persistence

Check Secret In GNOME Keyring
    [Arguments]    ${expected_secret}
    # Looking up the secret succeeds only if the *same* keyring that stored it is
    # unlocked. If the password change re-created the keyring instead of re-keying
    # it, the secret is gone and this fails.
    ${secret} =    SSH.Execute As Current User    secret-tool lookup e2e-test keyring-persistence
    Should Be Equal    ${secret}    ${expected_secret}
