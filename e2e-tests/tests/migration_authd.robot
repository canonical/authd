*** Settings ***
Resource         resources/utils.resource
Resource         resources/authd.resource
Resource         resources/broker.resource

# Test Tags    robot:exit-on-failure
Test Setup       utils.Test Setup    snapshot=%{BROKER}-stable-installed
Test Teardown    utils.Test Teardown


*** Variables ***
${username}              %{E2E_USER}
${local_password}        qwer1234
${authd_snapshot_deb}    /var/lib/authd-e2e/authd.deb


*** Test Cases ***
Test login after updating authd to the version under test
    [Documentation]    A user registered on stable authd can still log in after
    ...    authd is upgraded to the version under test.
    ...
    ...    The ``-stable-installed`` snapshot has stable authd and broker. A
    ...    device-code login registers the account and populates the broker cache.
    ...    The test checks setup and logs in locally, upgrades authd and supported
    ...    gnome-shell packages, checks that authd is functional, then logs in
    ...    again with the local password. That login checks the account, cache,
    ...    home path and ownership.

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

    Update Authd    skip_if_authd_stable_ppa_is_unavailable=${True}

    Log Authd Package Policies
    Check Authd Is Functional

    # Log in with remote user with local password after upgrading
    Open Terminal
    Log In With Remote User Through CLI: Local Password    ${username}    ${local_password}
    Check Home Directory    ${username}

Test authd is available after package reinstall
    [Documentation]    Verify authd stays available after reinstalling the
    ...    running candidate package.
    ...
    ...    Reinstalling runs the package maintainer scripts against the
    ...    candidate's own runtime state, catching upgrade regressions where
    ...    ``authd.socket`` or ``authd.service`` fail to come back (such as
    ...    #2317 on Noble). Both units must be active, ``authd.service`` must
    ...    have a new invocation ID, and ``/run/authd.sock`` must accept
    ...    connections.
    ...
    ...    The VM snapshot stores the installed ``authd.deb`` so this test does
    ...    not depend on the version remaining in APT. Reprovision the VM if
    ...    the package or APT sources change.
    [Setup]    utils.Test Setup    snapshot=%{BROKER}-installed
    Check Provisioned Authd Package
    ${previous_invocation} =    Get Active Authd Service Invocation ID
    SSH.Execute    apt-mark unhold authd
    SSH.Execute    apt-get install -y --reinstall ${authd_snapshot_deb}    timeout=120
    ${new_invocation} =    Get Active Authd Service Invocation ID
    Should Not Be Equal    ${new_invocation}    ${previous_invocation}    authd.service did not restart
    Connect To Authd Socket


*** Keywords ***
Check Provisioned Authd Package
    ${version}    ${error}    ${status} =    SSH.Execute With Status    dpkg-deb -f ${authd_snapshot_deb} Version
    Should Be Equal As Integers    ${status}    0    Reprovision the VM with the package under test: ${error}
    ${installed_version} =    SSH.Execute    dpkg-query -W -f='\${Version}' authd
    Should Be Equal    ${version}    ${installed_version}    Reprovision the VM with the package under test.

    ${authd_deb} =    Get Environment Variable    AUTHD_DEB    ${EMPTY}
    Check Authd APT Sources    ${authd_deb}
    IF    $authd_deb
        ${result} =    Process.Run Process    sha256sum    --zero    --    ${authd_deb}
        Should Be Equal As Integers    ${result.rc}    0    ${result.stderr}
        ${checksum} =    SSH.Execute    sha256sum ${authd_snapshot_deb}
        Should Be Equal
        ...    ${checksum.split()[0]}
        ...    ${result.stdout.split()[0]}
        ...    Reprovision the VM with the package under test.
    END

Check Authd APT Sources
    [Arguments]    ${authd_deb}
    ${package_mode} =    Set Variable If    $authd_deb    local    apt
    ${authd_sources} =    Get Environment Variable    AUTHD_APT_SOURCE    ${EMPTY}
    ${system_sources} =    Get Environment Variable    APT_SOURCE    ${EMPTY}
    ${sources} =    SSH.Execute
    ...    if [ -f /var/lib/authd-e2e/apt-sources ]; then cat /var/lib/authd-e2e/apt-sources; fi
    Should Be Equal
    ...    ${sources}
    ...    ${package_mode}|${system_sources}|${authd_sources}
    ...    Reprovision the VM with the selected APT sources.
