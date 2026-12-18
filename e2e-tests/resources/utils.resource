*** Settings ***
Documentation    authd test resources

Resource         kvm.resource
Library          ./Journal.py    AS    Journal
Library          ./StringUtils.py    AS    StringUtils
Library          ./VideoLogger.py    AS    VideoLogger
Library          ./VNCRecorder.py    AS    VNCRecorder
Library          ./Snapshot.py    AS    Snapshot
Library          ./SSH.py    AS    SSH
Library          Collections
Library          Process
Library          OperatingSystem
Library          String


*** Variables ***
${SUITE_OUTPUT_DIR}            ${OUTPUT_DIR}/${SUITE_NAME.rsplit('.')[-1]}
# Save yarf debug screenshots as files in the suite output directory so that
# they are referenced by relative URLs in log.html instead of being embedded
# as base64. Set to an empty string to fall back to inline base64 embedding.
${YARF_IMAGE_DIR}              ${SUITE_OUTPUT_DIR}/screenshots
${OCR_CONFIDENCE_THRESHOLD}    92
${OCR_SIMILARITY_THRESHOLD}    92
# The archive mirrors can drop a package version that the VM's APT indexes
# still list, which makes the download fail with a 404. Refresh the indexes
# and upgrade once more. A second failure is reported as usual.
${FULL_UPGRADE_COMMAND}        if ! apt-get full-upgrade -y; then apt-get update --error-on=any; apt-get full-upgrade -y; fi


*** Keywords ***
Log In
    Log In With Password    ubuntu

Log In With Password
    [Arguments]    ${password}
    Wait Until GDM Login Screen Ready
    Select User
    Hid.Type String    ${password}
    Hid.Keys Combo    Return
    Wait Until Desktop Ready

Log In And Set Password
    [Arguments]    ${new_password}
    Wait Until GDM Login Screen Ready
    Select User
    Hid.Type String    ubuntu
    Hid.Keys Combo    Return

    Match Text    Changing password    30
    Sleep    2
    Hid.Type String    ubuntu
    Hid.Keys Combo    Return

    Match Text    New password    30    confidence=88
    Hid.Type String    ${new_password}
    Hid.Keys Combo    Return

    Match Text    Retype new password    30    confidence=88
    Hid.Type String    ${new_password}
    Hid.Keys Combo    Return

    Wait Until Desktop Ready

Select User
    Wait Until Keyword Succeeds    120 sec    1 sec
    ...    Try Select User

Try Select User
    Hid.Keys Combo    Return
    # The blinking text cursor can fuse with the field's placeholder text,
    # making OCR read it as e.g. "IPassword", which lowers confidence below
    # the suite's global threshold.
    Match Text    Password    confidence=88

Log Out
    # GDM can show the greeter before the old GNOME session has stopped.
    ${session_id} =    SSH.Execute    loginctl show-seat seat0 -p ActiveSession --value
    Should Not Be Empty    ${session_id}
    ${uid} =    SSH.Execute    loginctl show-session ${session_id} -p User --value
    Should Not Be Empty    ${uid}
    SSH.Execute    loginctl terminate-user ${uid}
    Wait Until Keyword Succeeds    2 min    1 sec    User Manager Should Be Stopped    ${uid}

User Manager Should Be Stopped
    [Arguments]    ${uid}
    ${state} =    SSH.Execute    systemctl show --property=ActiveState --value user@${uid}.service
    Should Be Equal    ${state}    inactive    msg=user@${uid}.service is ${state}, expected inactive

Lock Screen
    ${session_id}=    SSH.Execute    loginctl show-seat seat0 -p ActiveSession --value
    Should Not Be Empty    ${session_id}
    SSH.Execute    loginctl lock-session ${session_id}
    Wait Until Keyword Succeeds    30s    1s    Check Session Is Locked    ${session_id}

Check Session Is Locked
    [Arguments]    ${session_id}
    ${locked}=    SSH.Execute    loginctl show-session ${session_id} -p LockedHint --value
    Should Be Equal    ${locked}    yes

Unlock Screen With Password
    [Arguments]    ${password}
    # Locking the session can leave the display asleep until it receives input.
    Hid.Keys Combo    Return
    # Use a lower confidence threshold because the blinking text cursor can
    # merge with the prompt and lower OCR confidence
    Match Text    Enter your password    confidence=88
    Hid.Type String    ${password}
    Hid.Keys Combo    Return
    Wait Until Desktop Ready

Wait Until GDM Login Screen Ready
    Match Text    Not listed    180
    # Sometimes the "Not listed" is shown for a brief moment before the other
    # list items of the login screen are displayed, which resulted in the wrong
    # list item being clicked in the next step. To avoid that, we sleep for
    # 2 seconds to ensure the login screen is fully loaded before proceeding.
    BuiltIn.Sleep    2

Wait Until Desktop Ready
    [Arguments]    ${timeout}=1 min
    Wait Until Keyword Succeeds    ${timeout}    1 sec
    ...    Try Desktop Ready
    # Before 26.04, GNOME Shell sometimes starts with the Activities overview
    # opened, see https://bugs.launchpad.net/ubuntu/+source/gnome-shell/+bug/2145704.
    # That causes the next steps to fail, so we need to ensure the overview is
    # closed before proceeding.
    ${matches}=    Find Text    Type to search
    IF    ${matches}
        Log    Activities Overview is open, closing it
        Close Activities Overview
    END

Close Activities Overview
    WHILE    True
        Hid.Keys Combo    Escape
        BuiltIn.Sleep    1
        ${matches}=    Find Text    Type to search
        IF    not ${matches}    BREAK
    END

Try Desktop Ready
    Hid.Move Pointer To Proportional    1    1
    BuiltIn.Sleep    1
    Hid.Move Pointer To Proportional    0    1
    Match Text    Show Apps    5

Open Terminal
    IF    '%{RELEASE}' == 'noble'
        Launch App    org.gnome.Terminal.desktop
    ELSE
        Launch App    org.gnome.Ptyxis.desktop
    END
    Hid.Move Pointer To Proportional    1    1
    Match Text    @ubuntu:~$    120
    Hid.Keys Combo    F11
    Hid.Move Pointer To Proportional    1    1
    Match Text    @ubuntu:~$    120

Open Terminal In Sudo Mode
    Open Terminal
    Enter Sudo Mode In Terminal

Enter Sudo Mode In Terminal
    Hid.Type String    clear
    Hid.Keys Combo    Return
    Hid.Type String    sudo -s
    Hid.Keys Combo    Return
    Match Text    root@ubuntu    120
    Hid.Type String    clear
    Hid.Keys Combo    Return
    Match Text    root@ubuntu    120

Close Focused Window
    Hid.Keys Combo    Alt_L    F4

Close Terminal In Sudo Mode
    Hid.Type String    clear
    Hid.Keys Combo    Return
    Match Text    root@ubuntu    120
    Hid.Type String    exit
    Hid.Keys Combo    Return
    Close Focused Window

Clear Terminal
    Hid.Type String    clear
    Hid.Keys Combo    Return

Log Out From Terminal Session
    Match Text    @ubuntu    120
    # We are in a machinectl session, so we need to ^] thrice to exit properly
    Hid.Keys Combo    Control_L    ]
    Hid.Keys Combo    Control_L    ]
    Hid.Keys Combo    Control_L    ]

Log Out From su Session
    Match Text    @ubuntu    120
    Hid.Type String    exit
    Hid.Keys Combo    Return
    Match Text    @ubuntu:~$    30

Log Out From SSH Session
    Hid.Type String    exit
    Hid.Keys Combo    Return
    Match Text    ubuntu@ubuntu    120

Run Command In Terminal
    [Arguments]    ${command}    ${timeout}=${600}
    Open Terminal
    # Y21kLWZpbmlzaGVkCg== is the base64 encoding of "cmd-finished\n"
    # We use it to avoid that the `Match Text` below matches the command itself,
    # before the first clear is executed.
    Hid.Type String    clear && ${command} && echo Y21kLWZpbmlzaGVkCg== | base64 -d
    Hid.Keys Combo    Return
    Match Text    cmd-finished    ${timeout}
    Close Focused Window

Left Button Click
    BuiltIn.Sleep    0.5
    Click LEFT Button
    BuiltIn.Sleep    0.5
    Hid.Move Pointer To Proportional    1    1

# Run Command uses the Alt+F2 shortcut to open the "Run a Command" dialog and
# execute the given command.
# Consider using SSH.Execute As Current User instead, which is more reliable and
# faster because it doesn't use simulated keyboard input.

Run Command
    [Arguments]    ${command}
    Hid.Keys Combo    Alt_L    F2
    Match Text    Run a Command    15
    Hid.Type String    ${command}
    Wait Until Keyword Succeeds    5s    1s    Submit Run Command Dialog

Submit Run Command Dialog
    Hid.Keys Combo    Return
    # Ensure the dialog is closed, because sometimes the Return keypress does
    # not trigger the command execution and the dialog remains open.
    ${matches}=    Find Text    Run a Command
    Should Be Empty    ${matches}

Launch App
    [Arguments]    ${app-id}
    SSH.Execute As Current User    gtk-launch ${app-id}    timeout=60

Cancel Operation
    Hid.Keys Combo    Control_L    c
    Match Text    @ubuntu    15

Run Command With Authd State
    [Arguments]    ${command}    ${timeout}=120
    ${output} =    SSH.Execute
    ...    set -e; before_version=$(dpkg-query -W -f='\${Version}' authd); ${command}; after_version=$(dpkg-query -W -f='\${Version}' authd); echo; echo __AUTHD_STATE__; echo VersionChanged=$([ "$before_version" != "$after_version" ] && echo yes || echo no); echo Socket=$(systemctl is-active authd.socket || true); systemctl show authd.service -p ActiveState -p InvocationID
    ...    timeout=${timeout}
    RETURN    ${output}

Update Authd
    [Arguments]    ${skip_if_authd_stable_ppa_is_unavailable}=${False}
    ${apt_source_list}=    Get Environment Variable    APT_SOURCE    ${EMPTY}
    ${authd_apt_source_list}=    Get Environment Variable    AUTHD_APT_SOURCE    ${EMPTY}
    ${authd_apt_source_base}=    Get Environment Variable    AUTHD_APT_SOURCE_BASE    ${EMPTY}
    ${authd_deb}=    Get Environment Variable    AUTHD_DEB    ${EMPTY}
    IF    $apt_source_list == ''
        ${release_codename}=    SSH.Execute    . /etc/os-release && printf '%s' "$VERSION_CODENAME"
        ${apt_source_list}=    Set Variable    ${release_codename}-proposed,ppa:ubuntu-enterprise-desktop/authd-edge
    END
    ${apt_source_list}=    Replace String    ${apt_source_list}    ,    ${SPACE}
    ${apt_sources}=    Split String    ${apt_source_list}

    ${added_sources}=    Create List
    FOR    ${source}    IN    @{apt_sources}
        Add APT Source If Needed    ${source}    ${added_sources}
    END
    IF    $authd_apt_source_list == ''
        ${authd_sources}=    Set Variable    ${apt_sources}
    ELSE
        ${authd_apt_source_list}=    Replace String    ${authd_apt_source_list}    ,    ${SPACE}
        ${authd_sources}=    Split String    ${authd_apt_source_list}
    END

    FOR    ${source}    IN    @{authd_sources}
        Add APT Source If Needed    ${source}    ${added_sources}
    END
    Configure APT Policy    ${apt_sources}    ${authd_sources}
    ${release_codename}=    SSH.Execute    . /etc/os-release && printf '%s' "$VERSION_CODENAME"
    ${default_archive_sources}=    Create List    ${release_codename}    ${release_codename}-updates
    ...    ${release_codename}-security    ${release_codename}-backports
    ${authd_candidate_sources}=    Combine Lists    ${apt_sources}    ${authd_sources}    ${default_archive_sources}
    ${authd_candidate_sources}=    Remove Duplicates    ${authd_candidate_sources}

    ${apt_stdout}    ${apt_stderr}    ${apt_status}=    SSH.Execute With Status    apt-get update    timeout=300
    IF    $apt_status != 0
        ${apt_output}=    Catenate    ${apt_stdout}    ${apt_stderr}

        # Skip the test when using the default authd APT source base (the
        # stable PPA) and that PPA doesn't have a release yet for devel.
        IF    $skip_if_authd_stable_ppa_is_unavailable and $authd_apt_source_base == '' and $apt_status == 100 and '%{RELEASE}' == 'devel'
            ${release_codename}=    SSH.Execute    . /etc/os-release && printf '%s' "$VERSION_CODENAME"
            ${missing_stable_release_error}=    Set Variable
            ...    E: The repository 'https://ppa.launchpadcontent.net/ubuntu-enterprise-desktop/authd/ubuntu ${release_codename} Release' does not have a Release file.
            IF    $missing_stable_release_error in $apt_output
                Skip    Skipping migration test: the stable authd PPA has no release for ${release_codename}.
            END
        END
        Fail    apt-get update failed with exit status ${apt_status}; stdout: ${apt_stdout}; stderr: ${apt_stderr}
    END
    # authd constrains gnome-shell with a compatibility rule. Explicitly
    # install it because the base image's version may not satisfy authd's rule.
    SSH.Execute    apt-get install -y gnome-shell    timeout=120
    IF    $authd_deb != ''
        SSH.Copy To VM    ${authd_deb}    /home/ubuntu/authd-under-test.deb
        SSH.Execute    apt-mark unhold authd || true
        ${transaction_output} =    Run Command With Authd State
        ...    apt-get install -y --allow-downgrades /home/ubuntu/authd-under-test.deb
        ...    timeout=120
        Configure Local Authd Policy
        Verify Local Authd
        SSH.Execute    ${FULL_UPGRADE_COMMAND}    timeout=600
        Verify Local Authd
        RETURN    ${transaction_output}
    END

    ${transaction_output} =    Run Command With Authd State
    ...    ${FULL_UPGRADE_COMMAND}; apt-get install -y --allow-downgrades authd
    ...    timeout=720
    Verify Authd Source    ${authd_candidate_sources}
    RETURN    ${transaction_output}

Add APT Source
    [Arguments]    ${source}
    ${release_codename}=    SSH.Execute    . /etc/os-release && printf '%s' "$VERSION_CODENAME"
    ${default_archive_sources}=    Create List    ${release_codename}    ${release_codename}-updates
    ...    ${release_codename}-security    ${release_codename}-backports
    ${is_default_archive}=    Run Keyword And Return Status
    ...    List Should Contain Value    ${default_archive_sources}    ${source}
    IF    $is_default_archive    RETURN
    IF    '${source}'.startswith('ppa:')
        # Launchpad is sometimes slow or unavailable, so retry.
        Wait Until Keyword Succeeds    3x    10s
        ...    SSH.Execute    add-apt-repository -y -n ppa:${source[4:]}    timeout=300
    ELSE
        SSH.Execute
        ...    add-apt-repository -y -n -S 'deb http://archive.ubuntu.com/ubuntu/ ${source} main restricted universe multiverse'
    END

Add APT Source If Needed
    [Arguments]    ${source}    ${added_sources}
    ${already_added}=    Run Keyword And Return Status
    ...    List Should Contain Value    ${added_sources}    ${source}
    IF    not $already_added
        Add APT Source    ${source}
        Append To List    ${added_sources}    ${source}
    END

Get APT Pin
    [Arguments]    ${source}
    IF    '${source}'.startswith('ppa:')
        ${ppa}=    Get Substring    ${source}    4
        ${ppa}=    Replace String    ${ppa}    /    -
        RETURN    o=LP-PPA-${ppa}
    ELSE
        RETURN    a=${source}
    END

Get APT Source Reference
    [Arguments]    ${source}
    IF    '${source}'.startswith('ppa:')
        ${ppa}=    Get Substring    ${source}    4
        RETURN    /${ppa}/ubuntu
    ELSE
        RETURN    ${source}/
    END

Configure APT Policy
    [Arguments]    ${system_sources}    ${authd_sources}
    ${release_codename}=    SSH.Execute    . /etc/os-release && printf '%s' "$VERSION_CODENAME"
    ${system_policy_sources}=    Create List    @{system_sources}
    ${default_archive_sources}=    Create List    ${release_codename}    ${release_codename}-updates
    ...    ${release_codename}-security    ${release_codename}-backports
    FOR    ${source}    IN    @{default_archive_sources}
        Append To List    ${system_policy_sources}    ${source}
    END
    ${system_policy_sources}=    Remove Duplicates    ${system_policy_sources}
    ${authd_fallback_sources}=    Create List
    SSH.Execute
    ...    rm -f /etc/apt/preferences.d/99-e2e-system-source /etc/apt/preferences.d/99-e2e-authd-source /etc/apt/preferences.d/98-e2e-authd-source-fallback
    FOR    ${source}    IN    @{system_policy_sources}
        ${system_pin}=    Get APT Pin    ${source}
        SSH.Execute
        ...    printf '%s\n' 'Package: *' 'Pin: release ${system_pin}' 'Pin-Priority: 500' '' >> /etc/apt/preferences.d/99-e2e-system-source
    END
    FOR    ${source}    IN    @{authd_sources}
        ${source_is_system}=    Run Keyword And Return Status
        ...    List Should Contain Value    ${system_policy_sources}    ${source}
        IF    not $source_is_system
            ${source_is_default_archive}=    Run Keyword And Return Status
            ...    List Should Contain Value    ${default_archive_sources}    ${source}
            IF    not $source_is_default_archive
                Append To List    ${authd_fallback_sources}    ${source}
                ${authd_pin}=    Get APT Pin    ${source}
                SSH.Execute
                ...    printf '%s\n' 'Package: authd' 'Pin: release ${authd_pin}' 'Pin-Priority: 500' '' >> /etc/apt/preferences.d/99-e2e-authd-source
            END
        END
    END
    ${known_authd_ppas}=    Create List    ppa:ubuntu-enterprise-desktop/authd
    ...    ppa:ubuntu-enterprise-desktop/authd-edge    ppa:ubuntu-enterprise-desktop/authd-dev
    FOR    ${source}    IN    @{known_authd_ppas}
        ${source_is_system}=    Run Keyword And Return Status
        ...    List Should Contain Value    ${system_policy_sources}    ${source}
        ${source_is_authd}=    Run Keyword And Return Status
        ...    List Should Contain Value    ${authd_sources}    ${source}
        ${source_is_fallback}=    Run Keyword And Return Status
        ...    List Should Contain Value    ${authd_fallback_sources}    ${source}
        IF    not $source_is_system and not $source_is_authd and not $source_is_fallback
            Append To List    ${authd_fallback_sources}    ${source}
        END
    END
    FOR    ${source}    IN    @{authd_fallback_sources}
        ${authd_pin}=    Get APT Pin    ${source}
        SSH.Execute
        ...    printf '%s\n' 'Package: *' 'Pin: release ${authd_pin}' 'Pin-Priority: 100' '' >> /etc/apt/preferences.d/98-e2e-authd-source-fallback
    END

Configure Local Authd Policy
    ${authd_version}=    SSH.Execute    dpkg-query -W -f='\${Version}' authd
    SSH.Execute
    ...    printf '%s\n' 'Package: authd' 'Pin: version ${authd_version}' 'Pin-Priority: 1001' > /etc/apt/preferences.d/99-e2e-authd-source
    SSH.Execute    apt-mark hold authd

Verify Authd Source
    [Arguments]    ${sources}
    ${installed_version}=    SSH.Execute    dpkg-query -W -f='\${Version}' authd
    ${candidate_version}=    SSH.Execute    apt-cache policy authd | awk '/Candidate:/ { print $2; exit }'
    Should Be Equal    ${candidate_version}    ${installed_version}
    ${policy}=    SSH.Execute    apt-cache policy authd
    ${found_source}=    Set Variable    ${False}
    FOR    ${source}    IN    @{sources}
        ${source_reference}=    Get APT Source Reference    ${source}
        ${found_source}=    Run Keyword And Return Status
        ...    Should Contain    ${policy}    ${source_reference}
        IF    $found_source    BREAK
    END
    Should Be True    $found_source

Verify Local Authd
    ${installed_version}=    SSH.Execute    dpkg-query -W -f='\${Version}' authd
    Should Not Be Empty    ${installed_version}
    ${held_packages}=    SSH.Execute    apt-mark showhold
    Should Contain    ${held_packages}    authd

Sync System Time
    ${output}=    SSH.Execute    nm-online -q && systemctl restart systemd-timesyncd
    Log    ${output}    level=DEBUG
    ${output}=    SSH.Execute    timedatectl show -p NTPSynchronized | grep -q NTPSynchronized=yes
    Log    ${output}    level=DEBUG

Wait Until System Time Synced
    Wait Until Keyword Succeeds    1 min    1 sec
    ...    Sync System Time

Try machinectl login Prompt
    VAR    ${tries}=    3
    WHILE    ${tries} > 0
        Hid.Type String    machinectl login
        Hid.Keys Combo    Return
        ${match}=    Run Keyword And Return Status
        ...    Match Text    ubuntu login:    120
        IF    '${match}' == 'True'    BREAK
        Hid.Keys Combo    Control_L    ]
        Hid.Keys Combo    Control_L    ]
        Hid.Keys Combo    Control_L    ]
        ${tries}=    Evaluate    ${tries} - 1
    END

Terminal Password Change
    [Arguments]    ${new_password}
    Hid.Type String    passwd
    Hid.Keys Combo    Return
    Match Text    Current password:    5
    Hid.Type String    ubuntu
    Hid.Keys Combo    Return
    Match Text    New password:    5
    Hid.Type String    ${new_password}
    Hid.Keys Combo    Return
    Match Text    Retype new password:    5
    Hid.Type String    ${new_password}
    Hid.Keys Combo    Return
    Match Text    passwd: password updated successfully    30
    Clear Terminal

Terminal Password Change Error
    [Arguments]    ${new_password}    ${expected_error}
    Hid.Type String    passwd
    Hid.Keys Combo    Return
    Match Text    Current password:    5
    Hid.Type String    ubuntu
    Hid.Keys Combo    Return
    Match Text    New password:    5
    Hid.Type String    ${new_password}
    Hid.Keys Combo    Return
    Match Text    ${expected_error}
    Hid.Keys Combo    Control_L    d
    Match Text    password unchanged    10
    Match Text    ubuntu@ubuntu:~$    10
    Clear Terminal

Force Password Change
    Hid.Type String    passwd -e ubuntu
    Hid.Keys Combo    Return
    Match Text    passwd: password changed.    30

Escape Back to GDM Login Screen
    Hid.Keys Combo    Escape
    Match Text    Not listed    120

Log Installed Package Information
    [Arguments]    ${snapshot}
    ${broker_version}=    SSH.Execute
    ...    snap list %{BROKER} | awk -v broker='%{BROKER}' '$1 == broker {if ($3 ~ /^x[0-9]+$/) printf "%s (local, rev %s)\\n", $2, $3; else printf "%s (%s, rev %s)\\n", $2, $4, $3; exit}'
    ${authd_dependencies}=    SSH.Execute
    ...    { printf '%s\\n' authd gnome-shell; apt-cache depends authd | awk '/^[[:space:]|]+(Pre-Depends|Depends|Recommends|Breaks): / {print $2}'; } | sort -u | while read -r package; do if ! dpkg-query --show "$package" 2>/dev/null; then printf '%s (not installed)\\n' "$package"; fi; done
    # Keep stable package versions separate so migration setup does not
    # overwrite the under-test versions stored on the root suite.
    IF    '${snapshot}' == '%{BROKER}-stable-installed'
        Set Suite Metadata    authd and Dependencies (Stable)    ${authd_dependencies}    top=True
        Set Suite Metadata    Broker Version (Stable)    ${broker_version}    top=True
    ELSE
        Set Suite Metadata    authd and Dependencies    ${authd_dependencies}    top=True
        Set Suite Metadata    Broker Version    ${broker_version}    top=True
    END

    Log Authd Package Policies

Log Authd Package Policies
    ${authd_apt_policy}=    SSH.Execute    apt-cache policy authd
    ${gnome_shell_apt_policy}=    SSH.Execute    apt-cache policy gnome-shell yaru-theme-gnome-shell
    Log    authd apt policy:\n${authd_apt_policy}
    Log    gnome-shell apt policy:\n${gnome_shell_apt_policy}

### Setup ###

Restore Snapshot
    [Arguments]    ${snapshot}
    ${snapshot_override}=    Get Environment Variable    E2E_TEST_SNAPSHOT    ${EMPTY}
    IF    $snapshot_override
        ${snapshot}=    Set Variable    ${snapshot_override}
    END
    Snapshot.Restore    ${snapshot}
    Wait Until System Time Synced
    RETURN    ${snapshot}

Test Setup
    [Documentation]    Restores the suite snapshot, or the snapshot named by
    ...    E2E_TEST_SNAPSHOT when that environment variable is non-empty.
    [Arguments]    ${snapshot}
    Set Suite Metadata    Ubuntu Version    %{RELEASE}    top=True
    Set Suite Metadata    Broker    %{BROKER}    top=True
    ${snapshot}=    Restore Snapshot    ${snapshot}
    Log Installed Package Information    ${snapshot}
    Journal.Start Receiving Journal
    VNCRecorder.Start Recording

### Teardown ###

Test Teardown
    VNCRecorder.Stop Recording
    Journal.Stop Receiving Journal
    VideoLogger.Log videos
    Journal.Log Journal
