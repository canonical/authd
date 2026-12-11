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
    ...    reason before returning to the user list. Some GNOME Shell versions
    ...    also show their own generic failure message.

    Change Broker Configuration    owner    different-user
    Start Log In With Remote User Through GDM    ${username}
    Select Broker Through GDM
    Complete Device Code Login And Check GDM Denial
    Match Text    Not listed    120


*** Keywords ***
Complete Device Code Login And Check GDM Denial
    ${user_code} =    Get Device Code From Screen
    ${command} =    Browser.Get Login Command    ${user_code}    ${SUITE_OUTPUT_DIR}
    ${browser} =    Process.Start Process    @{command}
    ...    stdout=${SUITE_OUTPUT_DIR}/gdm-denial-browser.log    stderr=STDOUT
    TRY
        # GDM can clear the reason before the browser exits.
        Wait Until Keyword Succeeds    120s    1s    Check For GDM Denial Or Browser Failure    ${browser}
        # Rendering the browser recording can take another 30 seconds on CI.
        ${result} =    Process.Wait For Process    ${browser}    timeout=90s
        IF    $result is None    Fail    Browser login timed out.
        IF    $result.rc != 0
            Fail    Browser login failed (exit code ${result.rc}).
        END
    FINALLY
        ${result} =    Process.Terminate Process    ${browser}    kill=${TRUE}
        Log    ${result.stdout}
    END

Check For GDM Denial Or Browser Failure
    [Arguments]    ${browser}
    ${running} =    Process.Is Process Running    ${browser}
    # Stop retrying; the caller reports the browser failure.
    IF    not $running and $browser.returncode != 0    RETURN
    # The greeter can wrap the denial across OCR boxes.
    ${text} =    Read Text
    Should Match Regexp    ${text}    (?i)user\\s+not\\s+allowed\\s+in\\s+broker\\s+configuration
