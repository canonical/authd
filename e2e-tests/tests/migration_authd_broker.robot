*** Settings ***
Resource         resources/utils.resource
Resource         resources/authd.resource
Resource         resources/broker.resource

# Test Tags    robot:exit-on-failure
Test Setup       utils.Test Setup    snapshot=%{BROKER}-stable-installed
Test Teardown    utils.Test Teardown


*** Variables ***
${username}          %{E2E_USER}
${local_password}    qwer1234


*** Test Cases ***
Test login after upgrading authd and broker
    [Documentation]    A user registered on stable authd and broker should still
    ...    log in after both are upgraded.
    ...
    ...    The stable snapshot supplies stable authd and the configured broker.
    ...    A device-code login creates the user database entry and broker cache.
    ...    The test checks setup and logs in with the cached local password, then
    ...    upgrades the broker and authd with supported gnome-shell packages. It
    ...    checks that authd is active and restarted when its version changes,
    ...    then checks login, home path, and ownership again. The single-component
    ...    tests help identify which upgrade caused a failure.

    # Log in with local user
    Log In

    # Log in with remote user with device code flow
    Open Terminal
    Log In With Remote User Through CLI: QR Code    ${username}    ${local_password}
    # Check remote user is properly added to the system
    Check If User Was Added Properly    ${username}
    Log Out From Terminal Session
    Close Focused Window

    # Log in with remote user with local password
    Open Terminal
    Log In With Remote User Through CLI: Local Password    ${username}    ${local_password}
    Log Out From su Session
    Close Focused Window

    Update Broker
    ${previous_invocation} =    Get Active Authd Service Invocation ID
    ${transaction_output} =    Update Authd    skip_if_authd_stable_ppa_is_unavailable=${True}

    Check Authd Restarted    ${previous_invocation}    ${transaction_output}
    Log Authd Package Policies

    # Log in with remote user with local password after upgrading
    Open Terminal
    Log In With Remote User Through CLI: Local Password    ${username}    ${local_password}
    Check Home Directory    ${username}
