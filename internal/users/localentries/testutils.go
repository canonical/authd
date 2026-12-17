package localentries

import (
	"github.com/canonical/authd/internal/testsdetection"
)

var originalDefaultOptions = defaultOptions

const (
	// Z_ForTests_GroupFilePathEnv is the env variable to set the group file path during
	// integration tests.
	// nolint:revive,nolintlint // We want to use underscores in the function name here.
	Z_ForTests_GroupFilePathEnv = "AUTHD_INTEGRATIONTESTS_GROUP_FILE_PATH"

	// Z_ForTests_GroupFileOutputPathEnv is the env variable to set the group file output
	// path during integration tests.
	// nolint:revive,nolintlint // We want to use underscores in the function name here.
	Z_ForTests_GroupFileOutputPathEnv = "AUTHD_INTEGRATIONTESTS_GROUP_OUTPUT_FILE_PATH"
)

// Z_ForTests_RestoreDefaultOptions restores the defaultOptions to their original values.
//
// nolint:revive,nolintlint // We want to use underscores in the function name here.
func Z_ForTests_RestoreDefaultOptions() {
	testsdetection.MustBeTesting()

	defaultOptions = originalDefaultOptions
}

// Z_ForTests_SetGroupPath sets the groupPath for the defaultOptions.
// Tests using this can't be run in parallel.
// Call Z_ForTests_RestoreDefaultOptions to restore the original value.
//
// nolint:revive,nolintlint // We want to use underscores in the function name here.
func Z_ForTests_SetGroupPath(inputGroupPath, outputGroupPath string) {
	testsdetection.MustBeTesting()

	defaultOptions.inputGroupPath = inputGroupPath
	defaultOptions.outputGroupPath = outputGroupPath
	// Tests mocking /etc/group run unprivileged and cannot read host /etc/gshadow.
	defaultOptions.inputGshadowPath = ""
	defaultOptions.outputGshadowPath = ""
}

// Z_ForTests_SetGshadowPath sets the gshadow path for defaultOptions in tests.
//
// nolint:revive,nolintlint // We want to use underscores in the function name here.
func Z_ForTests_SetGshadowPath(inputGshadowPath, outputGshadowPath string) {
	testsdetection.MustBeTesting()

	defaultOptions.inputGshadowPath = inputGshadowPath
	defaultOptions.outputGshadowPath = outputGshadowPath
}

// Z_ForTests_SetAfterFileReplaceHook injects a failure after replacing a local file.
// Tests using this can't be run in parallel.
//
// nolint:revive,nolintlint // We want to use underscores in the function name here.
func Z_ForTests_SetAfterFileReplaceHook(fn func(path string) error) {
	testsdetection.MustBeTesting()

	defaultOptions.afterFileReplace = fn
}

// Z_ForTests_SetPasswdPath sets the passwd path for defaultOptions in tests.
//
// nolint:revive,nolintlint // We want to use underscores in the function name here.
func Z_ForTests_SetPasswdPath(inputPasswdPath string) {
	testsdetection.MustBeTesting()

	defaultOptions.inputPasswdPath = inputPasswdPath
}
