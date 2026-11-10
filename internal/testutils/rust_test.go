package testutils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMergeGoCoverageFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	dst := filepath.Join(dir, "combined")
	src := filepath.Join(dir, "part")
	require.NoError(t, os.WriteFile(dst, []byte("a.go:1.1,2.2 1 0\nb.go:3.1,4.4 1 1\n"), 0600))
	require.NoError(t, os.WriteFile(src, []byte("a.go:1.1,2.2 1 1\nb.go:3.1,4.4 1 0\nc.go:5.1,6.6 1 0\n"), 0600))

	mergeGoCoverageFiles(t, dst, src)

	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.Equal(t, "a.go:1.1,2.2 1 1\nb.go:3.1,4.4 1 1\nc.go:5.1,6.6 1 0\n", string(got))
}
