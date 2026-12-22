package common

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewVersionPreservesRPMCaret(t *testing.T) {
	const version = "1:0.10.0^124.git-1^git.el10^snapshot"
	got, err := NewVersion(version)
	require.NoError(t, err)
	require.Equal(t, version, got.String())
}
