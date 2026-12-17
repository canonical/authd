*** Settings ***
Documentation    Tests an administrator changing an authd account's Unix name.

Resource         resources/utils.resource
Resource         resources/authd.resource
Resource         resources/broker.resource
Library          String

Test Setup       utils.Test Setup    snapshot=%{BROKER}-installed
Test Teardown    utils.Test Teardown


*** Variables ***
${provider_name}     %{E2E_USER}
${local_password}    qwer1234
${new_name}          authd-e2e-renamed
${local_group}       authd-e2e-renamegroup


*** Test Cases ***
Test authctl user set-name
    [Documentation]    Rename an account provisioned with a short Unix name. Check that neither
    ...    its old Unix name nor its provider name resolves, while its IDs, home and group
    ...    memberships stay intact. A later login with the new name must keep the rename.
    Change Authd Configuration    use_short_usernames    true
    ${old_name} =    Fetch From Left    ${provider_name.lower()}    @
    Log In
    Open Terminal
    Log In With Remote User Through CLI: QR Code    ${provider_name}    ${local_password}    ${old_name}
    Check If User Was Added Properly    ${old_name}
    Log Out From Terminal Session
    Close Focused Window

    ${before} =    Get Account Fields    ${old_name}
    Should Be Equal    ${before}[0]    ${old_name}
    SSH.Execute    groupadd ${local_group}
    SSH.Execute    gpasswd -a '${old_name}' ${local_group}
    Check Local Group Member    ${old_name}

    SSH.Execute    loginctl terminate-user '${old_name}' || true
    Wait Until Keyword Succeeds    30s    1s    SSH.Execute    test -z "$(pgrep -u ${before}[2])"
    ${output} =    SSH.Execute    authctl user set-name '${provider_name}' ${new_name} 2>&1
    Should Contain    ${output}    User '${old_name}' renamed to '${new_name}'.
    Should Contain    ${output}    The user's private group was renamed to '${new_name}' as well.
    Should Contain    ${output}    still refers to the old username
    Check Old Names Are Gone    ${old_name}
    Check Renamed Account    ${before}

    Change Authd Configuration    use_short_usernames    false
    Open Terminal
    Log In With Remote User Through CLI: Local Password    ${new_name}    ${local_password}
    Check Renamed Account    ${before}
    Check Old Names Are Gone    ${old_name}
    Log Out From su Session
    Close Focused Window

Test renamed Entra user completes native login and device registration
    [Documentation]    Verify that after renaming an account, native Entra ID
    ...    authentication and device registration still use the stored provider
    ...    username rather than the local Unix name (regression coverage for
    ...    canonical/authd#2011).
    [Tags]    requires:msentraid
    Change Authd Configuration    use_short_usernames    true
    ${old_name} =    Fetch From Left    ${provider_name.lower()}    @
    Log In
    Open Terminal
    Log In With Remote User Through CLI: QR Code    ${provider_name}    ${local_password}    ${old_name}
    Check If User Was Added Properly    ${old_name}
    Log Out From Terminal Session
    Close Focused Window

    ${before} =    Get Account Fields    ${old_name}
    SSH.Execute    loginctl terminate-user '${old_name}' || true
    Wait Until Keyword Succeeds    30s    1s    SSH.Execute    test -z "$(pgrep -u ${before}[2])"
    SSH.Execute    authctl user set-name '${old_name}' ${new_name}

    # Enable device registration and native Entra auth *after* the rename so
    # both paths run under the renamed Unix account. Because the user already
    # exists, authd skips provider selection; with register_device newly enabled
    # and device_code disabled, the broker offers only entra_auth.
    Enable Device Registration
    Change Broker Configuration    entra_auth    true
    Change Broker Configuration    device_code    false

    Open Terminal
    Try machinectl login Prompt
    Hid.Type String    ${new_name}
    Hid.Keys Combo    Return
    Enter Entra ID Password And MFA    Match Text    ${new_name}@ubuntu:~$    1
    Check Renamed Account    ${before}    check_local_group=${FALSE}
    Check That Device Was Registered    ${provider_name}
    Log Out From Terminal Session
    Close Focused Window


*** Keywords ***
Get Account Fields
    [Arguments]    ${name}
    ${entry} =    SSH.Execute    getent passwd '${name}'
    ${fields} =    Split String    ${entry}    :
    RETURN    ${fields}

Check Old Names Are Gone
    [Arguments]    ${old_name}
    FOR    ${name}    IN    ${old_name}    ${provider_name}
        ${passwd} =    SSH.Execute    getent passwd '${name}' || true
        Should Be Empty    ${passwd}
        ${group} =    SSH.Execute    getent group '${name}' || true
        Should Be Empty    ${group}
    END

Check Renamed Account
    [Arguments]    ${before}    ${check_local_group}=${TRUE}
    ${after} =    Get Account Fields    ${new_name}
    Should Be Equal    ${after}[0]    ${new_name}
    Should Be Equal    ${after}[2]    ${before}[2]
    Should Be Equal    ${after}[3]    ${before}[3]
    Should Be Equal    ${after}[5]    ${before}[5]
    ${home_owner} =    SSH.Execute    stat -c %u:%g '${after}[5]'
    Should Be Equal    ${home_owner}    ${before}[2]:${before}[3]
    ${group} =    SSH.Execute    getent group ${new_name}
    Should Start With    ${group}    ${new_name}::${before}[3]:
    IF    ${check_local_group}    Check Local Group Member    ${new_name}

Check Local Group Member
    [Arguments]    ${name}
    ${members} =    SSH.Execute    getent group ${local_group} | cut -d: -f4
    Should Be Equal    ${members}    ${name}
    ${gshadow_members} =    SSH.Execute    getent gshadow ${local_group} | cut -d: -f4
    Should Be Equal    ${gshadow_members}    ${name}
