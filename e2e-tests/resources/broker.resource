*** Settings ***
Documentation    Broker resource for the e2e tests.
...
...              This is the single broker resource file. It defines all
...              broker-specific variables (loaded from broker_vars.py based
...              on the BROKER environment variable) and all broker keywords.

Resource         kvm.resource
Resource         resources/utils.resource
Resource         resources/authd.resource
Library          ./Browser.py    AS    Browser
Library          ./TOTP.py    AS    TOTP
Library          ./EntraTAP.py    AS    EntraTAP
Library          Hid.py    AS    Hid
Library          OperatingSystem
Library          String
Variables        ./broker_vars.py


*** Keywords ***
Update Broker
    [Documentation]    Install the broker snap built from the current branch
    ...                when one was provided for the test run. Otherwise
    ...                refresh the broker from the edge channel.
    ${broker_snap} =    Get Environment Variable    BROKER_SNAP    ${EMPTY}
    IF    $broker_snap != ''
        SSH.Copy To VM    ${broker_snap}    /home/ubuntu/broker-under-test.snap
        SSH.Execute    snap install --dangerous /home/ubuntu/broker-under-test.snap
    ELSE
        SSH.Execute    snap refresh ${BROKER_SNAP_NAME} --edge
    END

Disable Broker And Purge Config
    SSH.Execute    snap stop ${BROKER_SNAP_NAME}
    SSH.Execute    rm ${AUTHD_BROKER_CFG}
    SSH.Execute    systemctl restart authd.service

Log In With Remote User Through CLI: QR Code
    [Arguments]    ${username}    ${local_password}
    Start Log In With Remote User Through CLI: QR Code    ${username}
    Select Provider
    Continue Log In With Remote User: Authenticate In External Browser
    Continue Log In With Remote User Through CLI: Define Local Password    ${username}    ${local_password}

Start Log In With Remote User Through CLI: QR Code
    [Arguments]    ${username}
    Try machinectl login Prompt
    Hid.Type String    ${username}
    Hid.Keys Combo    Return

Select Provider
    Match Text    Select your provider:    15
    Match Text    2. ${PROVIDER_DISPLAY_NAME}

    Hid.Type String    2

Regenerate QR Code
    Match Text    regex:Request\\s*new\\s*code    120    confidence=88
    Hid.Keys Combo    Return
    Match Text    ${DEVICE_URL}    15

Continue Log In With Remote User: Authenticate In External Browser
    ${user_code} =    Get Device Code From Screen
    Browser.Login    ${user_code}    ${SUITE_OUTPUT_DIR}

Get Device Code From Screen
    # Wait until the verification URL is displayed.
    Match Text    ${DEVICE_URL}
    # The code can be rendered separately from its label, so wait until the
    # actual code is available before starting the browser login.
    ${user_code} =    Wait Until Keyword Succeeds    30s    1s    Extract Device Code
    RETURN    ${user_code}

Extract Device Code
    ${text} =    Read Text
    ${user_code} =    StringUtils.First Match    ${DEVICE_URL_REGEX}    ${text}
    # OCR can read some letters as lowercase.
    ${user_code} =    String.Convert To Upper Case    ${user_code}
    RETURN    ${user_code}

Continue Log In With Remote User Through CLI: Define Local Password
    [Arguments]    ${username}    ${local_password}
    # The terminal should now be visible and focused again.
    # Check that we're prompted to set a local password.
    Match Text    New password:    120

    # Set a local password
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

    # Confirm the local password
    Match Text    Confirm password:
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

    # Wait for the login to complete
    Wait For Shell Prompt After Login    ${username.lower()}@ubuntu

Wait For Shell Prompt After Login
    [Documentation]    Waits for the shell prompt that indicates a successful login.
    ...
    ...                If the prompt never appears and the test is one of the two
    ...                migration tests that run the stable authd, inspects the journal
    ...                to tell the specific "granted but System error" failure apart
    ...                from an ordinary login failure before attributing it to a known
    ...                bug. An ordinary wrong-password failure is logged by login
    ...                as "Authentication failure", whereas the flaky failure
    ...                tracked in https://github.com/canonical/authd/issues/1642
    ...                is logged as "System error": PAM_SYSTEM_ERR returned by the
    ...                (stable) authd PAM module *after* the broker already
    ...                granted access. The edge/fixed authd never returns that, so
    ...                this check is restricted to the migration tests (the only tests
    ...                that run the stable authd) to avoid masking genuine failures.
    [Arguments]    ${shell_prompt}    ${timeout_sec}=120
    ${status}    ${error} =    Run Keyword And Ignore Error
    ...    Match Text    ${shell_prompt}    ${timeout_sec}
    IF    '${status}' == 'PASS'    RETURN

    # TODO: Remove this #1642 check once the next authd stable release is out,
    # since it includes the fix for https://github.com/canonical/authd/issues/1642.
    # The shell prompt did not appear. Only attribute the failure to #1642 if we are
    # running one of the migration tests (where the stable, unfixed authd is active)
    # and the journal shows login failing with a PAM "System error".
    IF    '${TEST NAME}' == 'Test login after updating authd to the version under test' or '${TEST NAME}' == 'Test login after upgrading authd and broker'
        ${system_error} =    SSH.Execute
        ...    sudo journalctl --no-pager --since "10 minutes ago" | grep "FAILED LOGIN" | grep "System error" || true
        IF    $system_error != ''
            Skip
            ...    Login failed with a PAM "System error" after authentication succeeded. This is the flaky failure tracked in https://github.com/canonical/authd/issues/1642.\n\nMatching journal line(s):\n${system_error}
        END
    END
    Fail    ${error}

Log In With Remote User Through CLI: Local Password
    [Arguments]    ${username}    ${local_password}
    Hid.Type String    clear
    Hid.Keys Combo    Return
    Hid.Type String    su ${username}
    Hid.Keys Combo    Return
    Match Text    regex:Enter\\s*your\\s*(?:local\\s*)?password:    120
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return
    Wait For Shell Prompt After Login    ${username.lower()}@ubuntu:~$

Check That su To Local User Goes To Local Broker
    Hid.Type String    su ubuntu
    Hid.Keys Combo    Return
    Match Text    Password:    120
    Hid.Type String    ubuntu    # The password for the local user is the same as the username in our test setup
    Hid.Keys Combo    Return
    Match Text    ubuntu@ubuntu:~$    120

Check That Username Cannot Be Changed When Using su
    [Arguments]    ${username}
    Hid.Type String    su ${username}
    Hid.Keys Combo    Return
    Try Navigating Back to User Selection
    Cancel Operation
    Match Text    su: Critical error - immediate abort    120

Try Navigating Back to User Selection
    # First screen is the autoselected local password flow
    Match Text    regex:Enter\\s*your\\s*(?:local\\s*)?password:    120
    Hid.Keys Combo    Escape

    # The previous screen should be the authentication flow selection
    Match Text    Select the authentication flow:    120
    Hid.Keys Combo    Escape

    # For existing users the provider is already known, so the provider-selection
    # screen is skipped. Pressing Escape should not navigate back to user or
    # provider selection; the user is stuck at the authentication-flow screen.
    Match Text    Select the authentication flow:    120
    Hid.Keys Combo    Escape
    Match Text    Select the authentication flow:    120

Log In With Remote User Through CLI: Local Password And Expect Failure
    [Arguments]    ${username}    ${local_password}
    Hid.Type String    clear
    Hid.Keys Combo    Return
    Hid.Type String    su ${username}
    Hid.Keys Combo    Return
    Match Text    regex:Enter\\s*your\\s*(?:local\\s*)?password:    120
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return
    Check That Remote User Is Not Allowed To Log In
    # su exits automatically after authentication failure; wait for the shell prompt.
    Match Text    @ubuntu:~$    30

Remove Registered Owner
    [Documentation]    Removes the auto-registration drop-in that the broker creates when
    ...               the first user logs in, so that subsequent OWNER-based tests start
    ...               from a known-clean state.
    SSH.Execute    rm -f ${BROKER_CFG_DIR}/20-owner-autoregistration.conf
    Restart Broker

Block Network Access To Identity Provider
    [Documentation]    Blocks outbound HTTPS traffic (IPv4 and IPv6) to simulate the identity
    ...               provider being unreachable. The iptables rules are automatically reverted
    ...               when the VM snapshot is restored at the start of the next test.
    SSH.Execute    iptables -I OUTPUT -p tcp --dport 443 -j REJECT
    SSH.Execute    ip6tables -I OUTPUT -p tcp --dport 443 -j REJECT

# Uses sed to change the broker configuration.
# It should match both commented and uncommented lines.
# The full command looks like:
#    sed -i 's/#*${config_key} = .*/${config_key} = ${config_value}/g' ${BROKER_CFG}

Change Broker Configuration
    [Arguments]    ${config_key}    ${config_value}
    SSH.Execute    sed -i 's|^#*${config_key} =.*|${config_key} = ${config_value}|g' ${BROKER_CFG}
    Restart Broker

# Pretty much the same as the function above, but since YARF does not have support for
# shifted characters yet, we need to do some workarounds.

Change allowed_users In Broker Configuration
    [Arguments]    ${config_value}
    SSH.Execute    sed -i 's/^#*allowed_users =.*/allowed_users = ${config_value}/g' ${BROKER_CFG}
    Restart Broker

Comment Key In Broker Configuration
    [Arguments]    ${config_key}
    SSH.Execute    sed -i 's/^#*${config_key} =.*/#${config_key} = .*/g' ${BROKER_CFG}
    Restart Broker

Restart Broker
    [Documentation]    Restart the broker and capture its state if the SSH command fails.
    TRY
        SSH.Execute    snap restart ${BROKER_SNAP_NAME}
    EXCEPT    AS    ${error}
        Run Broker Restart Diagnostic    snap changes    snap changes
        Run Broker Restart Diagnostic    broker services    snap services ${BROKER_SNAP_NAME}
        Run Broker Restart Diagnostic    broker systemd unit
        ...    systemctl status "snap.${BROKER_SNAP_NAME}.${BROKER_SNAP_NAME}.service" --no-pager --full
        Run Broker Restart Diagnostic    pending systemd jobs    systemctl list-jobs --no-pager
        Run Broker Restart Diagnostic    snap processes
        ...    ps -eo pid,ppid,state,etime,comm,args | grep -E '[s]nap (restart|start|stop)|[s]napd'
        Fail    ${error}
    END

Run Broker Restart Diagnostic
    [Arguments]    ${name}    ${command}
    TRY
        ${stdout}    ${stderr}    ${exit_code} =    SSH.Execute With Status
        ...    ${command}    timeout=10
        Log    ${name} (rc=${exit_code}) stdout=${stdout} stderr=${stderr}    WARN
    EXCEPT    AS    ${error}
        Log    ${name}: ${error}    WARN
    END

Log In With Remote User Through SSH: QR Code
    [Arguments]    ${username}    ${local_password}
    Start Log In With Remote User Through SSH: QR Code    ${username}
    Select Provider through SSH
    Continue Log In With Remote User: Authenticate In External Browser
    Continue Log In With Remote User Through SSH: QR Code
    Continue Log In With Remote User Through SSH: Define Local Password    ${username}    ${local_password}

Start Log In With Remote User Through SSH: QR Code
    [Arguments]    ${username}
    Hid.Type String    ssh ${username}@localhost
    Hid.Keys Combo    Return
    Builtin.Sleep    2
    Hid.Type String    yes
    Hid.Keys Combo    Return

Select Provider through SSH
    Match Text    2. ${PROVIDER_DISPLAY_NAME}    120
    Match Text    Choose your provider:    120
    Hid.Type String    2
    Hid.Keys Combo    Return

Continue Log In With Remote User Through SSH: QR Code
    Match Text    Choose action:    120
    Hid.Type String    1
    Hid.Keys Combo    Return

Continue Log In With Remote User Through SSH: Define Local Password
    [Arguments]    ${username}    ${local_password}
    Match Text    Create a local password:    120
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

    Match Text    Confirm Password:    120
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

    Match Text    ${username}@ubuntu:~$    120

Log In With Remote User Through SSH: Local Password
    [Arguments]    ${username}    ${local_password}
    Hid.Type String    ssh ${username}@localhost
    Hid.Keys Combo    Return
    Match Text    regex:Enter\\s*your\\s*(?:local\\s*)?password:    120
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return
    Match Text    ${username}@ubuntu:~$    120

Log In With Remote User Through GDM: QR Code
    [Arguments]    ${username}    ${local_password}
    Start Log In With Remote User Through GDM    ${username}
    Select Broker Through GDM
    Continue Log In With Remote User: Authenticate In External Browser
    Continue Log In With Remote User Through GDM: Define Local Password    ${local_password}

Start Log In With Remote User Through GDM
    [Arguments]    ${username}
    Wait Until GDM Login Screen Ready
    Move Pointer To Not listed
    Left Button Click

    # Enter the username. The field's placeholder text is lighter than normal
    # text, and the blinking text cursor can fuse with it (OCR reads
    # "IUsername"), so it often OCRs below the suite's global confidence
    # threshold.
    Match Text    Username    30    confidence=88
    Hid.Type String    ${username}
    Hid.Keys Combo    Return

Select Broker Through GDM
    Match Text    Select the broker    120
    Move Pointer To ${PROVIDER_DISPLAY_NAME}
    Left Button Click

Enter Entra ID Password And MFA
    [Arguments]    ${success_keyword}    @{success_args}
    # With the device code flow disabled there is only one flow; the PAM module
    # auto-selects it and goes directly to the Entra ID password prompt.
    Match Text    Enter your Entra ID password    30    similarity=90
    Hid.Type String    %{E2E_PASSWORD}
    Hid.Keys Combo    Return

    # Retry only codes the broker rejects. The broker caps this MFA step at
    # three submissions.
    Match Text    Enter your MFA code    30    similarity=88
    ${previous_totp_code} =    Set Variable    ${EMPTY}
    FOR    ${attempt}    IN RANGE    3
        ${rejections_before} =    Count Entra TOTP Rejections
        ${totp_code} =    TOTP.Generate Totp Code    ${previous_totp_code}
        Hid.Type String    ${totp_code}
        Hid.Keys Combo    Return

        ${authenticated} =    Wait Until Keyword Succeeds    1 min    1 sec
        ...    Check Entra TOTP Outcome    ${rejections_before}    ${success_keyword}    @{success_args}
        IF    ${authenticated}    RETURN
        ${previous_totp_code} =    Set Variable    ${totp_code}
        # The broker denies the flow after the third wrong code instead of
        # re-prompting, so wait for a new prompt only when a retry remains.
        IF    ${attempt} < 2
            Match Text    Enter your MFA code    30    similarity=88
        END
    END
    Fail    Entra rejected three TOTP submissions

Check Entra TOTP Outcome
    [Arguments]    ${rejections_before}    ${success_keyword}    @{success_args}
    # The previous rejection stays on screen while the next code is verified,
    # so count fresh rejections in the journal instead of matching screen text.
    ${rejections} =    Count Entra TOTP Rejections
    IF    ${rejections} != ${rejections_before}    RETURN    ${FALSE}
    ${authenticated} =    Run Keyword And Return Status
    ...    ${success_keyword}    @{success_args}
    IF    ${authenticated}    RETURN    ${TRUE}
    Fail    Waiting for the Entra MFA result

Count Entra TOTP Rejections
    ${rejections} =    SSH.Execute
    ...    sudo journalctl --no-pager | grep -c "Incorrect MFA code" || test $? -eq 1
    RETURN    ${rejections}

Continue Log In With Remote User Through GDM: Define Local Password
    [Arguments]    ${local_password}
    ${prompt_matches}    ${prompt_image} =    Match Text    Create a local password    120
    # Check that the QR dialog is not visible anymore (see #1973)
    ${device_url_matches} =    Find Text    ${DEVICE_URL}    image=${prompt_image}
    Should Be Empty    ${device_url_matches}
    ...    Local password entry is shown overlayed over QR code dialog
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

    Match Text    Please, type the new passphrase again    120
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

    # Saving the password can take nearly a minute on CI, before GNOME starts.
    Wait Until Desktop Ready    timeout=2 min

Log In With Remote User Through GDM: Entra Password
    [Arguments]    ${username}
    Start Log In With Remote User Through GDM    ${username}
    Select Broker Through GDM
    Continue Log In With Remote User Through GDM: Entra Password

Continue Log In With Remote User Through GDM: Entra Password
    Enter Entra ID Password And MFA    Try Desktop Ready

    Wait Until Desktop Ready

Log In With Remote User Through GDM: Local Password
    [Arguments]    ${username}    ${local_password}
    Wait Until GDM Login Screen Ready
    Move Pointer To Not listed
    Left Button Click
    # Enter the username. The field's placeholder text is lighter than normal
    # text, and the blinking text cursor can fuse with it (OCR reads
    # "IUsername"), so it often OCRs below the suite's global confidence
    # threshold.
    Match Text    Username    30    confidence=88
    Hid.Type String    ${username}
    Hid.Keys Combo    Return

    # Use a lower confidence threshold because the blinking text cursor can
    # merge with the prompt and lower OCR confidence
    Match Text    Enter your password    confidence=88
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

    Wait Until Desktop Ready

Check User Information
    [Arguments]    ${username}
    ${output} =    SSH.Execute    getent passwd ${username}
    Should Contain    ${output}    ${username.lower()}:x:

Check Configuration Value
    [Arguments]    ${config_key}    ${expected_value}
    ${content} =    SSH.Execute    grep ${config_key} ${BROKER_CFG}
    Should Contain    ${content}    ${expected_value}

Check If Owner Was Registered
    [Arguments]    ${username}
    ${content} =    SSH.Execute    cat ${BROKER_CFG_DIR}/20-owner-autoregistration.conf
    Should Contain    ${content}    owner = ${username}

Check Home Directory
    [Arguments]    ${username}    ${base_dir}=/home
    ${home_dir} =    SSH.Execute    getent passwd ${username} | cut -d: -f6
    Should Start With    ${home_dir}    ${base_dir}/
    ${ownership} =    SSH.Execute    stat -c %U:%G ${home_dir}
    Should Be Equal    ${ownership}    ${username}:${username}

Create File In User Home
    [Arguments]    ${username}    ${filename}
    ${home_dir} =    SSH.Execute    getent passwd ${username} | cut -d: -f6
    Should Not Be Empty    ${home_dir}
    SSH.Execute As User    ${username}    touch ${home_dir}/${filename}
    RETURN    ${home_dir}

Add User To Sudo Group
    [Arguments]    ${username}
    SSH.Execute    sudo usermod -aG sudo '${username}'

Check User Shell
    [Arguments]    ${username}
    ${shell} =    SSH.Execute    getent passwd ${username} | cut -d: -f7
    Should Be Equal    ${shell}    /usr/bin/bash

Check That Remote User Is Not Allowed To Log In
    Match Text    authentication failure: user not allowed in broker configuration    120

Check That Login Is Handled By PAM Unix
    Match Text    Password:

Check If User Was Added Properly
    [Arguments]    ${username}    ${password}=${local_password}
    Wait Until Keyword Succeeds    30s    1s    Check User Information    ${username}
    IF    '${BROKER_SNAP_NAME}' == 'authd-msentraid'
        Wait Until Keyword Succeeds    120s    1s    Check User Groups    ${username}    ${remote_group}
        Check That Remote User Can Run Sudo Commands    ${password}
    END

Check User Groups
    [Arguments]    ${username}    ${remote_group}
    ${output} =    SSH.Execute    groups ${username.lower()}
    Should Contain    ${output}    sudo
    Should Contain    ${output}    ${remote_group}

Enable Device Registration
    [Documentation]    Turns on automatic device registration in the broker config.
    ...               The 'register_device' key lives in the '[msentraid]' section and is
    ...               only meaningful for the msentraid broker.
    Change Broker Configuration    register_device    true

Check That Device Was Registered
    [Documentation]    Verifies that device registration data was persisted for the user.
    ...
    ...               On successful registration the broker stores the device registration
    ...               data in the user's cached token at
    ...               <SNAP_DATA>/<issuer>/<username>/token.json. The data is held in the
    ...               'DeviceRegistrationData' field, which is null when the device is not
    ...               registered and a (base64-encoded) string once it is. We assert over
    ...               SSH because the on-disk state is the authoritative outcome and is not
    ...               observable on screen.
    [Arguments]    ${username}
    # The issuer (tenant-specific) is part of the path, so glob across issuer dirs.
    # 'current' is a symlink to the snap revision, so '-L' is needed to descend
    # into it.
    ${token_path} =    SSH.Execute
    ...    sudo find -L /var/snap/${BROKER_SNAP_NAME}/current -path '*/${username}/token.json'
    Should Not Be Empty    ${token_path}
    ...    msg=No token.json found for ${username}; device auth did not cache a token.
    # DeviceRegistrationData is null when the device is not registered and a
    # (base64-encoded) string once it is.
    ${registered} =    SSH.Execute
    ...    sudo jq -r '.DeviceRegistrationData != null and .DeviceRegistrationData != ""' '${token_path}'
    Should Be Equal    ${registered}    true
    ...    msg=token.json has no DeviceRegistrationData; the device was not registered.

Log In With Remote User Through CLI: Entra Auth
    [Arguments]    ${username}
    Try machinectl login Prompt
    Hid.Type String    ${username}
    Hid.Keys Combo    Return

    Match Text    Select your provider:    15
    Match Text    2. ${PROVIDER_DISPLAY_NAME}
    Hid.Type String    2

    Enter Entra ID Password And MFA    Match Text    ${username}@ubuntu:~$    1

Log In With Remote User Through CLI: Entra Passwordless TAP
    [Arguments]    ${username}    ${local_password}    ${tap_code}
    Try machinectl login Prompt
    Hid.Type String    ${username}
    Hid.Keys Combo    Return

    # Broker selection: the local broker is always offered next to the remote
    # one. Disabling the device code flow only collapses the broker's auth-mode
    # menu (auto-selecting entra_auth), not this broker menu.
    Match Text    Select your provider:    15
    Match Text    2. ${PROVIDER_DISPLAY_NAME}
    Hid.Type String    2

    # Passwordless probe: entra_auth auto-selects and Entra returns a TAP
    # code-entry challenge instead of a password prompt.
    Match Text    Enter your MFA code:    120    similarity=88
    # ${tap_code} is a robot.api.types.Secret; unwrapping at the call site logs
    # the expression instead of the value (see EntraTAP.Create TAP For User).
    Hid.Type String    ${tap_code.value}
    Hid.Keys Combo    Return

    # No cached Entra password: chain into newpassword to set a local one.
    Continue Log In With Remote User Through CLI: Define Local Password    ${username}    ${local_password}

Log In With Remote User Through GDM: Entra Passwordless TAP
    [Arguments]    ${username}    ${local_password}    ${tap_code}
    Start Log In With Remote User Through GDM    ${username}
    Select Broker Through GDM
    Match Text    Enter your MFA code    120    similarity=88
    Hid.Type String    ${tap_code.value}
    Hid.Keys Combo    Return
    Continue Log In With Remote User Through GDM: Define Local Password    ${local_password}

Retry Passwordless Login
    [Arguments]    ${login_keyword}    ${reset_keyword}    ${login_transport}
    FOR    ${attempt}    IN RANGE    3
        ${status}    ${message} =    Run Keyword And Ignore Error
        ...    ${login_keyword}    ${login_transport}
        IF    '${status}' == 'PASS'    BREAK
        IF    ${attempt} < 2    Run Keyword    ${reset_keyword}
    END
    Should Be Equal    ${status}    PASS    msg=${message}

Prepare Passwordless Test
    [Arguments]    ${environment_variable}    ${skip_message}
    ${passwordless_user}=    Get Environment Variable    ${environment_variable}    ${EMPTY}
    Set Suite Variable    ${username}    ${passwordless_user}
    utils.Test Setup    snapshot=%{BROKER}-installed
    IF    not $username    Skip    ${skip_message}
    Configure Passwordless Broker

Configure Passwordless Broker
    Change Broker Configuration    register_device    true
    Change Broker Configuration    entra_auth    true
    Change Broker Configuration    device_code    false

Reset Passwordless Test State
    utils.Restore Snapshot    %{BROKER}-installed
    Configure Passwordless Broker

Run Passwordless Login Attempt
    [Arguments]    ${login_keyword}
    VAR    ${tap_id}    ${None}
    TRY
        ${tap_code}    ${tap_id} =    Wait Until Keyword Succeeds    12x    60s
        ...    EntraTAP.Create TAP For User    ${username}

        Run Keyword    ${login_keyword}    ${username}    ${local_password}    ${tap_code}
    FINALLY
        IF    $tap_id is not None
            Run Keyword And Warn On Failure    Wait Until Keyword Succeeds    3x    2s
            ...    EntraTAP.Delete Tap By Id    ${username}    ${tap_id}
        END
    END

Enter Local Password In Polkit Prompt
    [Arguments]    ${local_password}
    Match Text    Enter your password    60
    Hid.Type String    ${local_password}
    Hid.Keys Combo    Return

Log In With Remote User Through Polkit: Entra Password
    [Arguments]    ${username}    ${marker_file}

    # Polkit auto-selects authentication via local password.
    # Cancel it ('r') to go back to the authentication-flow menu and choose the
    # Entra ID password + MFA flow instead.
    Match Text    Enter your password    30
    Hid.Type String    r
    Hid.Keys Combo    Return

    Match Text    Choose your authentication flow    30    confidence=88
    Match Text    2. Entra ID authentication    15
    Hid.Type String    2
    Hid.Keys Combo    Return

    Enter Entra ID Password And MFA    SSH.Execute    test -f "${marker_file}"
