package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vul-dbgen/common"
)

func TestUpdateDbRequiresBothCSAFNamespaces(t *testing.T) {
	const rolling = "redhat_csaf:rolling"
	const rhel10 = "redhat_csaf:rhel10"
	for _, tc := range []struct {
		name       string
		namespaces []string
		wantOK     bool
	}{
		{name: "missing both", namespaces: []string{"centos:9"}},
		{name: "missing Hummingbird", namespaces: []string{rhel10}},
		{name: "missing RHEL 10", namespaces: []string{rolling}},
		{name: "both present", namespaces: []string{rolling, rhel10}, wantOK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			db, err := memdbOpen(dir + string(os.PathSeparator))
			require.NoError(t, err)
			t.Cleanup(db.Close)

			// These are the records that survived metadata filtering, not the raw feed.
			var vulns []*common.Vulnerability
			for _, ns := range tc.namespaces {
				vulns = append(vulns, &common.Vulnerability{Name: "CVE-2026-0001", Namespace: ns, Severity: common.High})
			}
			require.NoError(t, db.InsertVulnerabilities(vulns, nil, nil))

			files := []string{filepath.Join(dir, common.CompactCVEDBName), filepath.Join(dir, common.RegularCVEDBName)}
			previous := []byte("previous database")
			for _, file := range files {
				require.NoError(t, os.WriteFile(file, previous, 0o600))
			}

			require.Equal(t, tc.wantOK, db.UpdateDb("1.0"))
			for _, file := range files {
				contents, err := os.ReadFile(file)
				require.NoError(t, err)
				if tc.wantOK {
					require.NotEmpty(t, contents)
					require.NotEqual(t, previous, contents)
				} else {
					require.Equal(t, previous, contents)
				}
			}
		})
	}
}
