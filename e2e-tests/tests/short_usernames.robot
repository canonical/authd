*** Settings ***
Documentation    Tests new accounts created with short Unix names.

Resource         resources/utils.resource
Resource         resources/authd.resource
Resource         resources/broker.resource
Library          String

Test Setup       Test Setup
Test Teardown    utils.Test Teardown


*** Variables ***
${username}          %{E2E_USER}
${local_password}    qwer1234


*** Test Cases ***
Test short username stays after disabling the setting
    [Documentation]    Create an account using its full provider name. Both names must resolve to
    ...    the short account, and turning the setting off must leave its name, IDs and home intact.
    Log In
    Open Terminal
    Log In With Remote User Through CLI: QR Code    ${username}    ${local_password}    ${short_username}
    ${before} =    Check Short Account
    Log Out From Terminal Session
    Close Focused Window

    Open Terminal
    Log In With Remote User Through CLI: Local Password    ${short_username}    ${local_password}
    Log Out From su Session

    Change Authd Configuration    use_short_usernames    false
    Log In With Remote User Through CLI: Local Password    ${username}    ${local_password}    ${short_username}
    ${after} =    Check Short Account
    Should Be Equal    ${after}    ${before}
    Log Out From su Session

Test SSH login with a short username
    [Documentation]    Enroll using the full provider name. The first SSH connection already
    ...    has the old account profile, so it must ask the user to reconnect with the Unix name.
    ${command} =    Catenate
    ...    printf '%s\\n' 'Match User ${short_username}' ' KbdInteractiveAuthentication yes'
    ...    > /etc/ssh/sshd_config.d/91-authd-short-usernames.conf
    SSH.Execute    ${command}
    # Socket-activated sshd on newer Ubuntu releases reads the drop-in per connection.
    SSH.Execute    if systemctl is-active -q ssh.service; then systemctl reload ssh.service; fi
    Change Broker Configuration    ssh_allowed_suffixes_first_auth    ${username}

    Log In
    Open Terminal
    Start Log In With Remote User Through SSH: QR Code    ${username}
    Select Provider through SSH
    Continue Log In With Remote User: Authenticate In External Browser
    Continue Log In With Remote User Through SSH: QR Code
    Set Local Password Through SSH    ${local_password}
    Match Text    Connect again with the Unix username    120
    Close Focused Window

    Open Terminal
    Log In With Remote User Through SSH: Local Password    ${short_username}    ${local_password}
    Check Short Account
    Log Out From SSH Session


*** Keywords ***
Test Setup
    utils.Test Setup    snapshot=%{BROKER}-installed
    Change Authd Configuration    use_short_usernames    true
    ${short} =    Fetch From Left    ${username.lower()}    @
    VAR    ${short_username}    ${short}    scope=TEST

Check Short Account
    ${entry} =    SSH.Execute    getent passwd '${short_username}'
    ${provider_entry} =    SSH.Execute    getent passwd '${username}'
    Should Be Equal    ${entry}    ${provider_entry}
    ${fields} =    Split String    ${entry}    :
    Should Be Equal    ${fields}[0]    ${short_username}
    Should Be Equal    ${fields}[5]    /home/${short_username}
    Check Home Directory    ${short_username}
    ${group} =    SSH.Execute    getent group '${short_username}'
    Should Start With    ${group}    ${short_username}::${fields}[3]:
    RETURN    ${entry}
