*** Settings ***
Resource         resources/utils.resource
Resource         resources/authd.resource
Resource         resources/broker.resource

Test Setup       Test Setup
Test Teardown    Test Teardown

Test Tags        requires:msentraid


*** Variables ***
${username}                     ${EMPTY}
${fixture_started}              ${False}
${marker_file}                  /tmp/polkit-authd-test-no-gid
# Keep in sync with the broker's required Unix ID denial messages.
${unix_uid_missing_message}     Your account has no Unix UID in Microsoft Entra, but one is required. Contact your administrator.
${unix_gid_missing_message}     One or more of your groups have no Unix GID in Microsoft Entra, but one is required. Contact your administrator.
# Short parts of the messages for matching on screen. OCR can drop the spaces
# between words, so a long sentence rarely matches.
${unix_uid_missing_fragment}    no Unix UID in Microsoft Entra
${unix_gid_missing_fragment}    no Unix GID in Microsoft Entra


*** Test Cases ***
Test Entra Unix IDs are cached and can be applied
    [Documentation]    Verify the admin workflow for directory-assigned Entra UID and
    ...    GID extension attributes. The test authenticates the dedicated Entra user,
    ...    reads the authoritative token.json cache, verifies the cached UID and GID,
    ...    and applies them explicitly with authctl.

    Log In

    Open Terminal
    Log In With Remote User Through CLI: QR Code    ${username}    ${local_password}
    Check If User Was Added Properly    ${username}    ${local_password}    ${unix_ids_group}

    ${token_path}=    Wait Until Keyword Succeeds    30s    2s
    ...    Find User Token Cache    ${username}

    ${cache_mode}=    SSH.Execute    stat -c %a "$(dirname "${token_path}")"
    Should Be Equal As Strings    ${cache_mode}    700
    ${file_mode}=    SSH.Execute    stat -c %a "${token_path}"
    Should Be Equal As Strings    ${file_mode}    600

    ${cached_uid}=    Read Cached UID    ${token_path}
    Should Be Equal As Strings    ${cached_uid}    ${unix_ids_expected_uid}

    ${cached_gid}=    Read Cached Group Field    ${token_path}    ${unix_ids_group}    gid
    Should Be Equal As Strings    ${cached_gid}    ${unix_ids_expected_gid}

    ${cached_ugid}=    Read Cached Group Field    ${token_path}    ${unix_ids_group}    ugid
    Should Be Equal As Strings    ${cached_ugid}    ${unix_ids_expected_ugid}

    # Apply the cached values explicitly after inspecting them.
    Log Out From Terminal Session
    Close Focused Window
    SSH.Execute    loginctl terminate-user ${username} || true
    Wait Until Keyword Succeeds    30s    1s    SSH.Execute
    ...    test -z "$(pgrep -u ${username} || true)"

    ${uid_output}=    SSH.Execute    authctl user set-uid '${username}' ${unix_ids_expected_uid} 2>&1
    Should Contain    ${uid_output}
    ...    UID of user '${username}' set to ${unix_ids_expected_uid}.

    ${private_gid_output}=    SSH.Execute    authctl group set-gid '${username}' ${unix_ids_expected_uid} 2>&1
    Should Contain    ${private_gid_output}
    ...    GID of group '${username}' set to ${unix_ids_expected_uid}.

    ${gid_output}=    SSH.Execute    authctl group set-gid '${unix_ids_group}' ${unix_ids_expected_gid} 2>&1
    Should Contain    ${gid_output}
    ...    GID of group '${unix_ids_group}' set to ${unix_ids_expected_gid}.

    ${actual_uid}=    SSH.Execute    getent passwd '${username}' | cut -d: -f3
    Should Be Equal As Strings    ${actual_uid}    ${unix_ids_expected_uid}
    ${actual_gid}=    SSH.Execute    getent group '${unix_ids_group}' | cut -d: -f3
    Should Be Equal As Strings    ${actual_gid}    ${unix_ids_expected_gid}

    Check Private Group Matches UID    ${username}    ${unix_ids_expected_uid}

Test Offline Login Uses Complete Cached Unix IDs Unless Provider Check Is Forced
    [Documentation]    Verify complete cached required UID and GID values allow offline
    ...    login when force_access_check_with_provider is false, but do not bypass a
    ...    forced provider check.

    Log In
    Change Broker Configuration Values
    ...    unix_gid_required=true
    ...    force_access_check_with_provider=false

    Open Terminal
    Log In With Remote User Through CLI: QR Code    ${username}    ${local_password}
    Check If User Was Added Properly    ${username}    ${local_password}    ${unix_ids_group}

    ${token_path}=    Wait Until Keyword Succeeds    30s    2s
    ...    Find User Token Cache    ${username}
    ${cached_uid}=    Read Cached UID    ${token_path}
    Should Be Equal As Strings    ${cached_uid}    ${unix_ids_expected_uid}
    ${cached_gid}=    Read Cached Group Field    ${token_path}    ${unix_ids_group}    gid
    Should Be Equal As Strings    ${cached_gid}    ${unix_ids_expected_gid}

    Log Out From Terminal Session
    Close Focused Window
    Block Network Access To Identity Provider

    Open Terminal
    Log In With Remote User Through CLI: Local Password    ${username}    ${local_password}
    ${offline_token_path}=    Wait Until Keyword Succeeds    30s    2s
    ...    Find User Token Cache    ${username}
    ${offline_uid}=    Read Cached UID    ${offline_token_path}
    Should Be Equal As Strings    ${offline_uid}    ${unix_ids_expected_uid}
    ${offline_gid}=    Read Cached Group Field    ${offline_token_path}    ${unix_ids_group}    gid
    Should Be Equal As Strings    ${offline_gid}    ${unix_ids_expected_gid}

    Log Out From su Session
    Close Focused Window
    Change Broker Configuration Values    force_access_check_with_provider=true

    Open Terminal
    Try Log In With Remote User    ${username}
    Check That Remote User Has No Available Authentication Modes

Test Required Entra Unix IDs deny and optional IDs allow login
    [Documentation]    Verify a fresh Entra auth lookup in the CLI rejects missing
    ...    required Unix IDs with the matching denial text. Optional IDs allow login
    ...    and leave the cached UID and GID empty.

    ${client_id}=    Get Environment Variable    AUTHD_MSENTRAID_CLIENT_ID
    Should Not Be Empty    ${client_id}
    ${clean_client_id}=    Evaluate    $client_id.lower().replace("-", "")
    ${full_uid_attribute}=    Set Variable
    ...    extension_${clean_client_id}_${unix_ids_uid_short_attribute}
    ${full_gid_attribute}=    Set Variable
    ...    extension_${clean_client_id}_${unix_ids_gid_short_attribute}
    ${full_uid_empty_attribute}=    Set Variable    ${full_uid_attribute}_empty
    ${full_gid_empty_attribute}=    Set Variable    ${full_gid_attribute}_empty

    Log In
    Open Terminal

    Change Broker Configuration Values
    ...    entra_auth=true
    ...    device_code=false
    ...    force_access_check_with_provider=true
    ...    unix_uid_attribute=${full_uid_empty_attribute}
    ...    unix_gid_attribute=${full_gid_attribute}
    ...    unix_uid_required=true
    ...    unix_gid_required=true
    Start Entra Auth Login
    Enter Entra ID Password And MFA    Check Missing Unix UID Error
    Match Text    Login incorrect    30

    Change Broker Configuration Values
    ...    unix_uid_attribute=${full_uid_empty_attribute}
    ...    unix_gid_attribute=${full_gid_empty_attribute}
    ...    unix_uid_required=false
    ...    unix_gid_required=true
    Retry Entra Auth Login
    Enter Entra ID Password And MFA    Check Missing Unix GID Error
    Match Text    Login incorrect    30

    Change Broker Configuration Values
    ...    unix_uid_required=false
    ...    unix_gid_required=false
    Retry Entra Auth Login
    Enter Entra ID Password And MFA    Match Text    ${username}@ubuntu:~$    1
    Check If User Was Added Properly    ${username}    ${local_password}
    ...    ${unix_ids_group}    check_sudo=${FALSE}

    ${token_path}=    Wait Until Keyword Succeeds    30s    2s
    ...    Find User Token Cache    ${username}
    ${cached_uid}=    Read Cached UID    ${token_path}
    Should Be Empty    ${cached_uid}
    ${cached_gid}=    Read Cached Group Field    ${token_path}    ${unix_ids_group}    gid
    Should Be Empty    ${cached_gid}

Test GDM login rejects a missing group GID then succeeds when optional
    [Documentation]    Verify GDM shows the required Unix GID denial, creates no
    ...    session, and returns to the user list. Then provisioning succeeds when the
    ...    group GID is optional.

    Change Broker Configuration Values
    ...    entra_auth=true
    ...    device_code=false
    ...    unix_gid_attribute=${unix_ids_gid_short_attribute}_empty
    ...    unix_gid_required=true
    ...    force_access_check_with_provider=true

    Start Log In With Remote User Through GDM    ${username}
    Select Broker Through GDM
    Enter Entra ID Password And MFA    Check GDM Shows Unix GID Denial
    Match Text    Not listed    120
    ${sessions}=    SSH.Execute
    ...    loginctl list-sessions --no-legend | awk '$3 == "${username}" {print}'
    Should Be Empty    ${sessions}

    Change Broker Configuration Values    unix_gid_required=false
    Start Log In With Remote User Through GDM    ${username}
    Select Broker Through GDM
    Continue Log In With Remote User Through GDM: Entra Password
    Check If User Was Added Properly    ${username}    ${local_password}
    ...    ${unix_ids_group}    check_sudo=${FALSE}

Test polkit authentication rejects a missing group GID then succeeds when optional
    [Documentation]    Verify polkit denies the Entra ID authentication when a required
    ...    group GID is missing, then authorizes pkexec when the group GID is optional.

    Change Broker Configuration Values
    ...    unix_gid_attribute=${unix_ids_gid_short_attribute}_empty
    ...    unix_gid_required=false

    Start Log In With Remote User Through GDM    ${username}
    Select Broker Through GDM
    Continue Log In With Remote User: Authenticate In External Browser
    Continue Log In With Remote User Through GDM: Define Local Password    ${local_password}
    Check If User Was Added Properly    ${username}    ${local_password}    ${unix_ids_group}
    Add User To Sudo Group    ${username}

    SSH.Execute    rm -f ${marker_file}
    Open Terminal
    Change Broker Configuration Values
    ...    entra_auth=true
    ...    device_code=false
    ...    unix_gid_required=true
    ...    force_access_check_with_provider=true
    ${cursor}=    SSH.Execute
    ...    journalctl -n 0 --show-cursor | sed -n 's/^-- [Cc]ursor: //p'
    Should Not Be Empty    ${cursor}

    Hid.Type String    pkexec touch ${marker_file}
    Hid.Keys Combo    Return
    Match Text    Enter your password    60
    Hid.Type String    r
    Hid.Keys Combo    Return
    Match Text    Choose your authentication flow    30    confidence=88
    Match Text    2. Entra ID authentication    15
    Hid.Type String    2
    Hid.Keys Combo    Return
    Enter Entra ID Password And MFA    Check Missing Unix GID Denial In Journal    ${cursor}
    ${marker_exists}=    SSH.Execute    test -e ${marker_file} && echo yes || true
    Should Be Empty    ${marker_exists}

    Match Text    Cancel    60
    Move Pointer To Cancel
    Left Button Click
    ${cancel_matches}=    Find Text    Cancel
    Should Be Empty    ${cancel_matches}
    ${marker_exists}=    SSH.Execute    test -e ${marker_file} && echo yes || true
    Should Be Empty    ${marker_exists}
    Change Broker Configuration Values    unix_gid_required=false

    Hid.Type String    pkexec touch ${marker_file}
    Hid.Keys Combo    Return
    Log In With Remote User Through Polkit: Entra Password    ${username}    ${marker_file}
    Wait Until Keyword Succeeds    30s    5s
    ...    Check Marker File Is Root Owned    ${marker_file}


*** Keywords ***
Test Setup
    ${credentials_set}=    Evaluate
    ...    all(os.environ.get(name) for name in ("E2E_UNIX_IDS_USER", "E2E_UNIX_IDS_PASSWORD", "E2E_UNIX_IDS_TOTP_SECRET"))
    ...    modules=os
    IF    not $credentials_set
        Skip    E2E_UNIX_IDS_USER, E2E_UNIX_IDS_PASSWORD, and E2E_UNIX_IDS_TOTP_SECRET must be set.
    END
    Credentials.Use Entra Account    E2E_UNIX_IDS
    Set Test Variable    ${username}    %{E2E_USER}
    Set Test Variable    ${fixture_started}    ${True}
    utils.Test Setup    snapshot=%{BROKER}-installed
    Change Broker Configuration Values
    ...    register_device=true
    ...    unix_uid_attribute=${unix_ids_uid_short_attribute}
    ...    unix_gid_attribute=${unix_ids_gid_short_attribute}
    ...    unix_uid_required=true
    ...    unix_gid_required=true

Test Teardown
    Credentials.Restore Entra Account
    IF    $fixture_started    utils.Test Teardown

Check Marker File Is Root Owned
    [Arguments]    ${marker_file}
    ${owner}=    SSH.Execute    stat -c %u ${marker_file}
    Should Be Equal As Integers    ${owner}    0

Check Private Group Matches UID
    [Arguments]    ${user}    ${uid}
    ${private_gid}=    SSH.Execute    getent group '${user}' | cut -d: -f3
    Should Be Equal As Strings    ${private_gid}    ${uid}
    ${primary_gid}=    SSH.Execute    id -g '${user}'
    Should Be Equal As Strings    ${primary_gid}    ${uid}

Find User Token Cache
    [Arguments]    ${user}
    ${path}=    SSH.Execute
    ...    for f in $(find -L /var/snap/${BROKER_SNAP_NAME}/current -type f -name token.json); do python3 -c 'import json,sys; sys.exit(0 if (json.load(open(sys.argv[1])).get("UserInfo",{}).get("name") or "").lower()==sys.argv[2].lower() else 1)' "$f" "${user}" && { printf '%s\n' "$(readlink -f "$f")"; break; }; done
    Should Not Be Empty    ${path}
    RETURN    ${path}

Read Cached UID
    [Arguments]    ${token_path}
    ${output}=    SSH.Execute
    ...    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["UserInfo"].get("uid", ""))' "${token_path}"
    RETURN    ${output}

Read Cached Group Field
    [Arguments]    ${token_path}    ${group_name}    ${field}
    ${output}=    SSH.Execute
    ...    python3 -c 'import json,sys; groups=[g for g in json.load(open(sys.argv[1]))["UserInfo"].get("groups",[]) if g.get("name","").lower()==sys.argv[2].lower()]; assert len(groups)==1, groups; print(groups[0].get(sys.argv[3], ""))' "${token_path}" "${group_name}" "${field}"
    RETURN    ${output}

Start Entra Auth Login
    Try machinectl login Prompt
    Hid.Type String    ${username}
    Hid.Keys Combo    Return
    Select Provider

Retry Entra Auth Login
    Hid.Type String    ${username}
    Hid.Keys Combo    Return
    Select Provider

Unix ID Message Pattern
    [Arguments]    ${fragment}
    # OCR can drop the spaces between words, so allow zero or more whitespace.
    ${pattern}=    Evaluate
    ...    r"(?i)" + r"\\s*".join(re.escape(word) for word in $fragment.split())
    ...    modules=re
    RETURN    ${pattern}

Check Screen Shows Unix ID Message
    [Arguments]    ${fragment}
    ${text}=    Read Text
    ${pattern}=    Unix ID Message Pattern    ${fragment}
    Should Match Regexp    ${text}    ${pattern}

Check Missing Unix UID Error
    Check Screen Shows Unix ID Message    ${unix_uid_missing_fragment}

Check Missing Unix GID Error
    Check Screen Shows Unix ID Message    ${unix_gid_missing_fragment}

Check GDM Shows Unix GID Denial
    Check Screen Shows Unix ID Message    ${unix_gid_missing_fragment}

Check Missing Unix GID Denial In Journal
    [Arguments]    ${cursor}
    ${denial}=    SSH.Execute
    ...    journalctl --after-cursor '${cursor}' --no-pager | grep -F 'IsAuthenticated result' | grep -F 'permission-denied' | grep -F '${unix_gid_missing_message}' || true
    Should Not Be Empty    ${denial}
