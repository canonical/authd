*** Settings ***
Resource         resources/utils.resource
Resource         resources/authd.resource
Resource         resources/broker.resource

# Test Tags    robot:exit-on-failure
Test Setup       utils.Test Setup    snapshot=%{BROKER}-installed
Test Teardown    utils.Test Teardown


*** Variables ***
${snapshot}    %{BROKER}-installed
${username}    %{E2E_USER}


*** Test Cases ***
Test that changing owner prevents remote logins
    [Documentation]    The broker denies the remote user when ``owner`` names
    ...    somebody else.
    ...
    ...    With ``allowed_users = OWNER``, the first remote user becomes owner only
    ...    when ``owner`` is unset. Once set, only that user can log in. The test
    ...    sets ``owner`` to another non-empty name so the broker denies this user
    ...    instead of auto-registering them.
    ...
    ...    The identity provider authenticates before the broker denies access. The
    ...    test completes the device-code flow before checking the failure message.
    ...
    ...    The local login is a baseline; it happens before the owner is changed.

    # Log in with local user
    Log In

    # Change owner to another user
    Change Broker Configuration    owner    different-user

    # Log in with remote user with device code flow
    Open Terminal
    Start Log In With Remote User Through CLI: QR Code    ${username}
    Select Provider
    Continue Log In With Remote User: Authenticate In External Browser
    Check That Remote User Is Not Allowed To Log In

Test GDM shows why the broker denied login
    [Documentation]    GDM shows the broker's reason for denying sign-in.
    ...
    ...    With ``owner`` set to someone else, the identity provider authenticates
    ...    the test user before the broker denies access. The greeter shows the
    ...    reason before returning to the user list. No session starts.

    Change Broker Configuration    owner    different-user
    Start Log In With Remote User Through GDM    ${username}
    Select Broker Through GDM
    ${browser_login} =    Start Remote Login In External Browser
    TRY
        # GDM can clear the reason before the browser exits.
        Wait Until Keyword Succeeds    120s    1s    Check That GDM Shows The Broker Denial
    FINALLY
        Browser.Wait For Login    ${browser_login}
    END
    Match Text    Not listed    120
    Check That Remote User Has No Session    ${username}


*** Keywords ***
Check That GDM Shows The Broker Denial
    # The greeter can wrap the denial across OCR boxes.
    ${text} =    Read Text
    Should Match Regexp    ${text}    (?i)user\\s+not\\s+allowed\\s+in\\s+broker\\s+configuration

Check That Remote User Has No Session
    [Arguments]    ${username}
    ${sessions} =    SSH.Execute    loginctl list-sessions --no-legend --no-pager --full
    ${escaped_username} =    Regexp Escape    ${username.lower()}
    Should Not Match Regexp    ${sessions}    (?m)^\\s*\\S+\\s+\\d+\\s+${escaped_username}(?:\\s|$)
