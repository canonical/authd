*** Settings ***
Resource         resources/utils.resource
Resource         resources/authd.resource

# Test Tags    robot:exit-on-failure
Test Setup       utils.Test Setup    snapshot=%{BROKER}-installed
Test Teardown    utils.Test Teardown


*** Variables ***
${authd_snapshot_deb}    /var/lib/authd-e2e/authd.deb


*** Test Cases ***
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
    Check Provisioned Authd Package
    ${previous_invocation} =    Get Active Authd Service Invocation ID
    ${transaction_output} =    Run Command With Authd State
    ...    DEBIAN_FRONTEND=noninteractive dpkg -i ${authd_snapshot_deb}
    ...    timeout=120
    Check Authd Restarted    ${previous_invocation}    ${transaction_output}    require_new_invocation=${True}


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
    ${sources} =    SSH.Execute
    ...    if [ -f /var/lib/authd-e2e/apt-sources ]; then cat /var/lib/authd-e2e/apt-sources; fi
    ${marker_mode} =    Evaluate    $sources.split("|", 1)[0]
    ${package_mode} =    Evaluate    "local" if $authd_deb or $marker_mode == "local" else "apt"
    ${authd_sources} =    Get Environment Variable    AUTHD_APT_SOURCE    ${EMPTY}
    ${system_sources} =    Get Environment Variable    APT_SOURCE    ${EMPTY}
    Should Be Equal
    ...    ${sources}
    ...    ${package_mode}|${system_sources}|${authd_sources}
    ...    Pass the matching APT source settings or reprovision the VM.
