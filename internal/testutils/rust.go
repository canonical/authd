package testutils

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/canonical/authd/internal/fileutils"
	"github.com/canonical/authd/internal/testlog"
	"github.com/stretchr/testify/require"
)

// LXDRustTargetDir is the persistent directory used for Rust build artifacts
// inside LXD test containers. It is under the ubuntu user's home so both the
// LXD test runner and warmup hook (which run as UID/GID 1000) can reuse it.
// It must match the path used by BuildRustNSSLib when RunningInLXD() is true.
const LXDRustTargetDir = "/home/ubuntu/.cache/authd-test/rust-build-artifacts"

// rustTargetDir returns the Rust build artifact directory.
// The TEST_RUST_TARGET env var overrides the default.
// Inside an LXD container the default is LXDRustTargetDir (persistent);
// elsewhere it is a path under os.TempDir().
func rustTargetDir() string {
	if t := os.Getenv("TEST_RUST_TARGET"); t != "" {
		return t
	}
	if RunningInLXD() {
		return LXDRustTargetDir
	}
	return filepath.Join(os.TempDir(), "authd-tests-rust-build-artifacts")
}

func getCargoPath() (path string, isNightly bool, err error) {
	cargo := os.Getenv("CARGO_PATH")
	if cargo == "" {
		cargo = "cargo"
	}

	//nolint:gosec // G204 we define the parameters here.
	v, err := exec.Command(cargo, "--version").CombinedOutput()
	if err != nil {
		return "", false, fmt.Errorf("cargo can't be executed: %w", err)
	}

	// Only nightly has code coverage enabled
	return cargo, strings.Contains(string(v), "nightly"), nil
}

// CanRunRustTests returns if we can run rust tests via cargo on this machine.
// It checks for code coverage report if supported.
func CanRunRustTests(coverageWanted bool) (err error) {
	_, isNightly, err := getCargoPath()
	if err != nil {
		return err
	}

	if !coverageWanted {
		return nil
	}

	// Only nightly has code coverage enabled
	if !isNightly {
		return errors.New("coverage is requested but your cargo/rust version does not support it (needs nightly)")
	}

	// We need grcov for coverage report. However, even --help or --version creates a profile file in current directory.
	// Doing that in a temporary directory we clean then.
	tmp, err := os.MkdirTemp("", "grcov-test-*")
	if err != nil {
		return fmt.Errorf("can't create temporary directory to test grcov: %w", err)
	}
	defer os.RemoveAll(tmp)

	cmd := exec.Command("grcov", "--version")
	cmd.Env = append(os.Environ(), "LLVM_PROFILE_FILE="+tmp)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("grcov is needed for coverage report and can't be executed: %w", err)
	}

	return nil
}

// RustNSSBuildArgs returns the `cargo` arguments (run from [ProjectRoot]) used
// to build the NSS library into targetDir with the given extra features. The
// integration_tests and custom_socket features are always included. It is the
// single source of truth shared by BuildRustNSSLib and the LXD build-cache
// warmup, so their features and target dir (and thus cache keys) stay in sync.
func RustNSSBuildArgs(targetDir string, extraFeatures ...string) []string {
	features := append([]string{"integration_tests", "custom_socket"}, extraFeatures...)
	return rustNSSBuildArgs(targetDir, features)
}

func rustNSSBuildArgs(targetDir string, features []string) []string {
	return []string{"build", "--features", strings.Join(features, ","), "--target-dir", targetDir}
}

// BuildRustNSSLib builds the NSS library and links the compiled file to libPath.
func BuildRustNSSLib(t *testing.T, disableCoverage bool, features ...string) (libPath string, rustCovEnv []string) {
	t.Helper()

	return buildRustNSSLib(t, disableCoverage, append([]string{"integration_tests", "custom_socket"}, features...))
}

// BuildRustNSSLibWithoutDBOverride builds the NSS library without the
// integration_tests feature. The loaded library then leaves nsswitch.conf
// alone, so tests can exercise the real NSS configuration.
func BuildRustNSSLibWithoutDBOverride(t *testing.T, disableCoverage bool) (libPath string, rustCovEnv []string) {
	t.Helper()

	return buildRustNSSLib(t, disableCoverage, []string{"custom_socket"})
}

func buildRustNSSLib(t *testing.T, disableCoverage bool, features []string) (libPath string, rustCovEnv []string) {
	t.Helper()

	projectRoot := ProjectRoot()

	cargo, isNightly, err := getCargoPath()
	require.NoError(t, err, "Setup: looking for cargo")

	// Store the build artifacts in a common directory, so that they can be reused between tests.
	target := rustTargetDir()

	err = os.MkdirAll(target, 0700)
	require.NoError(t, err, "Setup: could not create Rust target dir")

	rustDir := filepath.Join(projectRoot, "nss")
	var covWorkDir string
	if !disableCoverage && CoverDirForTests() != "" {
		coverRoot := filepath.Join(CoverDirForTests(), "rust-cov")
		require.NoError(t, os.MkdirAll(coverRoot, 0700), "Setup: could not create Rust coverage dir")
		covWorkDir, err = os.MkdirTemp(coverRoot, "build-")
		require.NoError(t, err, "Setup: could not create Rust coverage work dir")
		t.Cleanup(func() { _ = os.RemoveAll(covWorkDir) })
		profileDir := filepath.Join(covWorkDir, "profiles")
		require.NoError(t, os.MkdirAll(profileDir, 0700), "Setup: could not create Rust coverage profile dir")
		rustCovEnv = []string{
			"RUSTFLAGS=-C instrument-coverage",
			"LLVM_PROFILE_FILE=" + filepath.Join(profileDir, "rust-%p-%m.profraw"),
		}
	}

	t.Logf("Locking Rust target dir %s", target)
	unlock, err := fileutils.LockDir(target)
	require.NoError(t, err, "Setup: could not lock Rust target dir")
	defer func() {
		require.NoError(t, unlock(), "Setup: could not unlock Rust target dir")
		t.Logf("Unlocked Rust target dir %s", target)
	}()
	t.Logf("Locked Rust target dir %s", target)

	// Builds the nss library.
	//nolint:gosec // G702 - test-only code; cargo path is from getCargoPath(), args are controlled.
	cmd := exec.Command(cargo, rustNSSBuildArgs(target, features)...)
	if TestVerbosity() > 0 {
		cmd.Args = append(cmd.Args, "--verbose")
	}
	// dpkg-buildflags sets many relevant environment variables, so we pass the whole environment.
	cmd.Env = append(os.Environ(), rustCovEnv...)
	cmd.Dir = projectRoot

	if isNightly && IsAsan() {
		cmd.Env = append(cmd.Env, "RUSTFLAGS=-Zsanitizer=address")
	}

	err = testlog.RunWithTiming(t, "Building NSS library", cmd)
	require.NoError(t, err, "Setup: could not build Rust NSS library")

	// When building the crate with dh-cargo, this env is set to indicate which architecture the code
	// is being compiled to. When it's set, the compiled is stored under target/$(DEB_HOST_RUST_TYPE)/debug,
	// rather than under target/debug, so we need to append at the end of target to ensure we use
	// the right path.
	// If the env is not set, the target stays the same.
	target = filepath.Join(target, os.Getenv("DEB_HOST_RUST_TYPE"))

	// Copy the library with the expected versioned name to a temporary directory, so that we can safely use
	// it from there after unlocking the target directory, which allows other tests to rebuild the library.
	libPath = filepath.Join(t.TempDir(), "libnss_authd.so.2")
	if err = fileutils.CopyFile(filepath.Join(target, "debug", "libnss_authd.so"), libPath); err != nil {
		require.ErrorIs(t, err, os.ErrExist, "Setup: failed to create versioned link to the library")
	}
	if covWorkDir != "" {
		binaryDir := filepath.Join(covWorkDir, "bin")
		require.NoError(t, os.MkdirAll(binaryDir, 0700), "Setup: could not create Rust coverage binary dir")
		require.NoError(t, fileutils.CopyFile(filepath.Join(target, "debug", "libnss_authd.so"),
			filepath.Join(binaryDir, "libnss_authd.so")), "Setup: could not copy Rust NSS library for coverage")
		registerRustCoverageCleanup(t, filepath.Join(covWorkDir, "profiles"), binaryDir,
			filepath.Join(covWorkDir, "rust_coverage.json"), rustDir)
	}

	return libPath, rustCovEnv
}

var rustCoverageMu sync.Mutex

// registerRustCoverageCleanup converts the profiles from one Rust build with
// the matching instrumented binary and merges the result into the shared Go
// coverage file.
func registerRustCoverageCleanup(t *testing.T, profileDir, binaryDir, rustJSONCoverage, src string) {
	t.Helper()

	t.Cleanup(func() {
		rustCoverageMu.Lock()
		defer rustCoverageMu.Unlock()

		//nolint:gosec // G204 we define what we cover ourself
		cmd := exec.Command("grcov", profileDir,
			"--binary-path", binaryDir,
			"--source-dir", src,
			"--ignore-not-existing",
			"--ignore=**/build.rs",
			"--ignore=**/*_tests.rs",
			"--ignore=**/testutils/**",
			"-t", "covdir",
			"-o", rustJSONCoverage)
		cmd.Env = append(os.Environ(), "LLVM_PROFILE_FILE="+filepath.Join(filepath.Dir(profileDir), "grcov.profraw"))

		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "Teardown: could not convert coverage to json format: %s", out)

		// Load our converted JSON profile.
		var results map[string]interface{}
		d, err := os.ReadFile(rustJSONCoverage)
		require.NoError(t, err, "Teardown: can't read our json coverage file")
		err = json.Unmarshal(d, &results)
		require.NoError(t, err, "Teardown: decode our json coverage file")

		outF, err := os.CreateTemp(filepath.Dir(profileDir), "rust2go-")
		require.NoErrorf(t, err, "Teardown: failed opening temporary golang compatible cover file: %s", err)
		outPath := outF.Name()
		defer func() { _ = os.Remove(outPath) }()
		scan(t, results, fqdnToPath(t, src), outF)
		require.NoError(t, outF.Close(), "Teardown: can’t close temporary golang compatible cover file")

		mergeGoCoverageFiles(t, filepath.Join(CoverDirForTests(), "rust-cov", "rust2go_coverage"), outPath)
	})
}

func mergeGoCoverageFiles(t *testing.T, dst, src string) {
	t.Helper()

	lines := make(map[string]string)
	add := func(path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				return
			}
			require.NoError(t, err, "Teardown: can't read coverage file %q", path)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if line == "" {
				continue
			}
			split := strings.LastIndexByte(line, ' ')
			if split < 0 {
				continue
			}
			key, count := line[:split], line[split+1:]
			if count != "0" {
				count = "1"
			}
			if lines[key] != "1" {
				lines[key] = count
			}
		}
	}
	add(dst)
	add(src)

	keys := make([]string, 0, len(lines))
	for key := range lines {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&out, "%s %s\n", key, lines[key])
	}
	require.NoError(t, os.WriteFile(dst, []byte(out.String()), 0600), "Teardown: can't write combined coverage file")
}

// scan iterates over children files and folders elements recursively.
func scan(t *testing.T, results map[string]interface{}, p string, w io.Writer) {
	t.Helper()

	// Scan a file.
	r := results["coverage"]
	if r != nil {
		res, ok := r.([]interface{})
		if !ok {
			t.Fatalf("%v for coverage report is not a slice of floats in interface", r)
		}
		convertRustFileResult(t, res, p, w)
		return
	}

	// Scan children files or folders.
	r = results["children"]
	if r != nil {
		res, ok := r.(map[string]interface{})
		if !ok {
			t.Fatalf("children %v is not a map of data", r)
		}
		// Iterate over files or dir.
		for elem, subResults := range res {
			// We are not interesting in other code than ours
			if elem == "/" {
				continue
			}

			res, ok := subResults.(map[string]interface{})
			// Skip summary coverage-related data
			if !ok {
				continue
			}
			scan(t, res, filepath.Join(p, elem), w)
		}
	}
}

// convertRustFileResult converts rust-formatted coverage content to go one and writes it to w.
func convertRustFileResult(t *testing.T, results []interface{}, p string, w io.Writer) {
	t.Helper()

	for l, r := range results {
		v, ok := r.(float64)
		if !ok {
			t.Fatalf("%v for coverage report is not a float", r)
		}
		var covered string
		switch v {
		case -1:
			continue
		case 0:
			covered = "0"
		default:
			// We are in mode set, so don’t count the number of runs
			covered = "1"
		}
		// We are doing line coverage and we don’t have the source line handy. Set it to 9999 then.
		writeGoCoverageLine(t, w, p, l+1, 9999, covered)
	}
}
