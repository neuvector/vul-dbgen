package redhat_csaf

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vul-dbgen/common"
)

// advisory is a trimmed Red Hat CSAF advisory with the same shape as the
// published Hummingbird (Red Hat Hardened Images) advisories. It also carries a
// RHEL product to make sure only Hummingbird components are kept.
const advisory = `{
  "document": {
    "aggregate_severity": {"text": "Important"},
    "tracking": {
      "id": "RHSA-2026:0001",
      "initial_release_date": "2026-11-13T13:36:04+00:00",
      "current_release_date": "2026-12-18T05:10:11+00:00"
    }
  },
  "product_tree": {
    "branches": [{
      "category": "vendor", "name": "Red Hat",
      "branches": [
        {"category": "product_family", "name": "Red Hat Hardened Images", "branches": [
          {"category": "product_name", "name": "Red Hat Hardened Images", "product": {
            "name": "Red Hat Hardened Images", "product_id": "Red Hat Hardened Images",
            "product_identification_helper": {"cpe": "cpe:/a:redhat:hummingbird:1"}}}
        ]},
        {"category": "product_family", "name": "Red Hat Enterprise Linux", "branches": [
          {"category": "product_name", "name": "Red Hat Enterprise Linux 9", "product": {
            "name": "Red Hat Enterprise Linux 9", "product_id": "BaseOS-9",
            "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9::baseos"}}}
        ]},
        {"category": "architecture", "name": "x86_64", "branches": [
          {"category": "product_version", "name": "openssl-libs-1:3.5.1-2.hum1@x86_64", "product": {
            "name": "openssl-libs-1:3.5.1-2.hum1@x86_64", "product_id": "openssl-libs-1:3.5.1-2.hum1@x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/openssl-libs@3.5.1-2.hum1?arch=x86_64&distro=hummingbird-20251124&epoch=1&repository_id=public-hummingbird-x86_64-rpms"}}},
          {"category": "product_version", "name": "zlib-0:1.3.1-1.hum1@x86_64", "product": {
            "name": "zlib-0:1.3.1-1.hum1@x86_64", "product_id": "zlib-0:1.3.1-1.hum1@x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/zlib@1.3.1-1.hum1?arch=x86_64&distro=hummingbird-20251124&repository_id=public-hummingbird-x86_64-rpms"}}},
          {"category": "product_version", "name": "openssl-libs-1:3.2.2-6.el9_5@x86_64", "product": {
            "name": "openssl-libs-1:3.2.2-6.el9_5@x86_64", "product_id": "openssl-libs-1:3.2.2-6.el9_5@x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/openssl-libs@3.2.2-6.el9_5?arch=x86_64&epoch=1"}}}
        ]},
        {"category": "architecture", "name": "aarch64", "branches": [
          {"category": "product_version", "name": "openssl-libs-1:3.5.1-2.hum1@aarch64", "product": {
            "name": "openssl-libs-1:3.5.1-2.hum1@aarch64", "product_id": "openssl-libs-1:3.5.1-2.hum1@aarch64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/openssl-libs@3.5.1-2.hum1?arch=aarch64&distro=hummingbird-20251124&epoch=1&repository_id=public-hummingbird-aarch64-rpms"}}}
        ]},
        {"category": "architecture", "name": "src", "branches": [
          {"category": "product_version", "name": "openssl-1:3.5.1-2.hum1@src", "product": {
            "name": "openssl-1:3.5.1-2.hum1@src", "product_id": "openssl-1:3.5.1-2.hum1@src",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/openssl@3.5.1-2.hum1?arch=src&distro=hummingbird-20251124&epoch=1&repository_id=public-hummingbird-source-rpms"}}}
        ]},
        {"category": "architecture", "name": "amd64", "branches": [
          {"category": "product_version", "name": "hi/openssl@sha256:abc", "product": {
            "name": "hi/openssl@sha256:abc", "product_id": "hi/openssl@sha256:abc",
            "product_identification_helper": {"purl": "pkg:oci/openssl@sha256%3Aabc?arch=amd64&repository_url=registry.access.redhat.com/hi/openssl&tag=3.5"}}}
        ]}
      ]
    }],
    "relationships": [
      {"category": "default_component_of", "product_reference": "openssl-libs-1:3.5.1-2.hum1@x86_64", "relates_to_product_reference": "Red Hat Hardened Images",
       "full_product_name": {"name": "x", "product_id": "Red Hat Hardened Images:openssl-libs-1:3.5.1-2.hum1@x86_64"}},
      {"category": "default_component_of", "product_reference": "openssl-libs-1:3.5.1-2.hum1@aarch64", "relates_to_product_reference": "Red Hat Hardened Images",
       "full_product_name": {"name": "x", "product_id": "Red Hat Hardened Images:openssl-libs-1:3.5.1-2.hum1@aarch64"}},
      {"category": "default_component_of", "product_reference": "openssl-1:3.5.1-2.hum1@src", "relates_to_product_reference": "Red Hat Hardened Images",
       "full_product_name": {"name": "x", "product_id": "Red Hat Hardened Images:openssl-1:3.5.1-2.hum1@src"}},
      {"category": "default_component_of", "product_reference": "hi/openssl@sha256:abc", "relates_to_product_reference": "Red Hat Hardened Images",
       "full_product_name": {"name": "x", "product_id": "Red Hat Hardened Images:hi/openssl@sha256:abc"}},
      {"category": "default_component_of", "product_reference": "zlib-0:1.3.1-1.hum1@x86_64", "relates_to_product_reference": "Red Hat Hardened Images",
       "full_product_name": {"name": "x", "product_id": "Red Hat Hardened Images:zlib-0:1.3.1-1.hum1@x86_64"}},
      {"category": "default_component_of", "product_reference": "openssl-libs-1:3.2.2-6.el9_5@x86_64", "relates_to_product_reference": "BaseOS-9",
       "full_product_name": {"name": "x", "product_id": "BaseOS-9:openssl-libs-1:3.2.2-6.el9_5@x86_64"}}
    ]
  },
  "vulnerabilities": [
    {
      "cve": "CVE-2026-0001",
      "release_date": "2026-11-12T14:15:32+00:00",
      "notes": [
        {"category": "summary", "text": "openssl: summary"},
        {"category": "description", "text": "A flaw was found in OpenSSL."}
      ],
      "product_status": {
        "fixed": [
          "Red Hat Hardened Images:openssl-libs-1:3.5.1-2.hum1@x86_64",
          "Red Hat Hardened Images:openssl-libs-1:3.5.1-2.hum1@aarch64",
          "Red Hat Hardened Images:openssl-1:3.5.1-2.hum1@src",
          "Red Hat Hardened Images:hi/openssl@sha256:abc",
          "BaseOS-9:openssl-libs-1:3.2.2-6.el9_5@x86_64"
        ],
        "known_not_affected": ["Red Hat Hardened Images:zlib-0:1.3.1-1.hum1@x86_64"]
      },
      "threats": [{"category": "impact", "details": "Important"}],
      "scores": [{"cvss_v3": {"baseScore": 8.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}, "products": []}]
    },
    {
      "cve": "CVE-2026-0002",
      "product_status": {"known_not_affected": ["Red Hat Hardened Images:zlib-0:1.3.1-1.hum1@x86_64"]},
      "threats": [{"category": "impact", "details": "Low"}]
    }
  ]
}`

func TestParseAdvisoryKeepsHummingbirdBinaryRPMs(t *testing.T) {
	vulns, err := parseAdvisory([]byte(advisory))
	require.NoError(t, err)
	require.Len(t, vulns, 1)

	v := vulns[0]
	require.Equal(t, "CVE-2026-0001", v.Name)
	require.Equal(t, hummingbirdNamespace, v.Namespace)
	require.Nil(t, v.CPEs)
	require.Equal(t, "https://access.redhat.com/security/cve/CVE-2026-0001", v.Link)
	require.Equal(t, "A flaw was found in OpenSSL.", v.Description)
	require.Equal(t, common.High, v.Severity)
	require.Equal(t, "Important", v.FeedRating)
	require.Equal(t, 8.8, v.CVSSv3.Score)
	require.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", v.CVSSv3.Vectors)
	require.Equal(t, "2026-11-12", v.IssuedDate.Format("2006-01-02"))
	require.Equal(t, "2026-12-18", v.LastModDate.Format("2006-01-02"))

	// src, oci and RHEL entries are dropped; the two arches collapse into one.
	require.Len(t, v.FixedIn, 1)
	require.Equal(t, hummingbirdNamespace, v.FixedIn[0].Feature.Namespace)
	require.Equal(t, "openssl-libs", v.FixedIn[0].Feature.Name)
	require.Equal(t, "1:3.5.1-2.hum1", v.FixedIn[0].Version.String())
}

func TestParsePurlVersion(t *testing.T) {
	tests := []struct {
		purl, name, version string
		ok                  bool
	}{
		{"pkg:rpm/redhat/zlib@1.3.1-1.hum1?arch=x86_64&distro=hummingbird-20251124", "zlib", "1.3.1-1.hum1", true},
		{"pkg:rpm/redhat/openssl-libs@3.5.1-2.hum1?arch=x86_64&epoch=1", "openssl-libs", "1:3.5.1-2.hum1", true},
		{"pkg:rpm/redhat/glibc@2.42-1.hum1?epoch=0&arch=noarch", "glibc", "2.42-1.hum1", true},
		{"pkg:rpm/redhat/libstdc%2B%2B@15.2.1-1.hum1?arch=x86_64", "libstdc++", "15.2.1-1.hum1", true},
		{"pkg:rpm/redhat/openssl@3.5.1-2.hum1?arch=src", "", "", false},
		{"pkg:oci/openssl@sha256%3Aabc?arch=amd64", "", "", false},
		{"pkg:rpm/redhat/noversion?arch=x86_64", "", "", false},
	}
	for _, tt := range tests {
		name, version, ok := parseBinaryRPMPurl(tt.purl)
		require.Equal(t, tt.ok, ok, tt.purl)
		require.Equal(t, tt.name, name, tt.purl)
		require.Equal(t, tt.version, version, tt.purl)
	}
}

func TestMergeKeepsEarliestFixPerPackage(t *testing.T) {
	later := common.Vulnerability{Name: "CVE-2026-0001", Namespace: hummingbirdNamespace, Severity: common.Medium,
		FixedIn: []common.FeatureVersion{
			{Feature: common.Feature{Namespace: hummingbirdNamespace, Name: "openssl-libs"}, Version: common.NewVersionUnsafe("1:3.5.2-1.hum1")},
			{Feature: common.Feature{Namespace: hummingbirdNamespace, Name: "openssl"}, Version: common.NewVersionUnsafe("1:3.5.2-1.hum1")},
		}}
	earlier := common.Vulnerability{Name: "CVE-2026-0001", Namespace: hummingbirdNamespace, Severity: common.High,
		FixedIn: []common.FeatureVersion{
			{Feature: common.Feature{Namespace: hummingbirdNamespace, Name: "openssl-libs"}, Version: common.NewVersionUnsafe("1:3.5.1-2.hum1")},
		}}

	merged := mergeVulnerabilities([]common.Vulnerability{later, earlier})
	require.Len(t, merged, 1)
	require.Equal(t, common.High, merged[0].Severity)
	require.Len(t, merged[0].FixedIn, 2)
	fixes := map[string]string{}
	for _, f := range merged[0].FixedIn {
		fixes[f.Feature.Name] = f.Version.String()
	}
	require.Equal(t, map[string]string{"openssl-libs": "1:3.5.1-2.hum1", "openssl": "1:3.5.2-1.hum1"}, fixes)
}

// Rebuilds insert ".N" before ".hum1"; RPM orders 1.1.hum1 after 1.hum1.
func TestMergeUsesRPMOrdering(t *testing.T) {
	fix := func(ver string) common.Vulnerability {
		return common.Vulnerability{Name: "CVE-2025-55130", Namespace: hummingbirdNamespace, FixedIn: []common.FeatureVersion{
			{Feature: common.Feature{Namespace: hummingbirdNamespace, Name: "nodejs25"}, Version: common.NewVersionUnsafe(ver)},
		}}
	}
	for _, order := range [][]string{{"25.9.0-1.1.hum1", "25.9.0-1.hum1"}, {"25.9.0-1.hum1", "25.9.0-1.1.hum1"}} {
		merged := mergeVulnerabilities([]common.Vulnerability{fix(order[0]), fix(order[1])})
		require.Len(t, merged, 1)
		require.Len(t, merged[0].FixedIn, 1)
		require.Equal(t, "25.9.0-1.hum1", merged[0].FixedIn[0].Version.String(), order)
	}
}

func TestRPMVerCmp(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"2.0", "2.0.1", -1},
		{"2.0.1a", "2.0.1", 1},
		{"5.5p10", "5.5p1", 1},
		{"xyz.4", "8", -1},
		{"1b.fc17", "1.fc17", -1},
		{"1.05", "1.5", 0},
		{"1.0~rc1", "1.0", -1},
		{"1.0^git1", "1.0", 1},
		{"1.0^git1", "1.01", -1},
		{"1.1.hum1", "1.hum1", 1},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, rpmVerCmp(tt.a, tt.b), "%s vs %s", tt.a, tt.b)
		require.Equal(t, -tt.want, rpmVerCmp(tt.b, tt.a), "%s vs %s", tt.b, tt.a)
	}
}

func TestFetchFromDir(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "rhsa-2026_0001.json"), []byte(advisory), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.txt"), []byte("ignored"), 0o644))

	vulns, err := fetchFromDir(dir)
	require.NoError(t, err)
	require.Len(t, vulns, 1)
	require.Equal(t, "CVE-2026-0001", vulns[0].Name)

	_, err = fetchFromDir(filepath.Join(dir, "missing"))
	require.Error(t, err)
}

// rhel10Advisory follows the published RHEL 10 advisories: each stream is a
// product with a minor-versioned CPE. It also lists a Hummingbird product for the
// same CVE, a layered RHEL 10 product (NVIDIA) and RHEL 9, which must be dropped.
const rhel10Advisory = `{
  "document": {"tracking": {"current_release_date": "2026-12-20T00:00:00+00:00"}},
  "product_tree": {
    "branches": [{
      "category": "vendor", "name": "Red Hat",
      "branches": [
        {"category": "product_family", "name": "Red Hat Enterprise Linux", "branches": [
          {"category": "product_name", "name": "Red Hat Enterprise Linux AppStream (v. 10)", "product": {
            "name": "x", "product_id": "AppStream-10.2.Z",
            "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:10.2"}}},
          {"category": "product_name", "name": "Red Hat Enterprise Linux BaseOS (v. 10)", "product": {
            "name": "x", "product_id": "BaseOS-10.2.Z",
            "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:10.2"}}},
          {"category": "product_name", "name": "Red Hat Enterprise Linux BaseOS EUS (v. 10.0)", "product": {
            "name": "x", "product_id": "BaseOS-10.0.0.Z.EUS",
            "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux_eus:10.0"}}},
          {"category": "product_name", "name": "Red Hat Enterprise Linux for NVIDIA", "product": {
            "name": "x", "product_id": "NVIDIA-10",
            "product_identification_helper": {"cpe": "cpe:/a:redhat:enterprise_linux_nvidia:10::el10"}}},
          {"category": "product_name", "name": "Red Hat Enterprise Linux AppStream (v. 9)", "product": {
            "name": "x", "product_id": "AppStream-9.7.0.Z.MAIN",
            "product_identification_helper": {"cpe": "cpe:/a:redhat:enterprise_linux:9::appstream"}}}
        ]},
        {"category": "product_family", "name": "Red Hat Hardened Images", "branches": [
          {"category": "product_name", "name": "Red Hat Hardened Images", "product": {
            "name": "x", "product_id": "Red Hat Hardened Images",
            "product_identification_helper": {"cpe": "cpe:/a:redhat:hummingbird:1"}}}
        ]},
        {"category": "architecture", "name": "x86_64", "branches": [
          {"category": "product_version", "name": "x", "product": {"name": "x", "product_id": "curl-0:8.12.1-4.el10_2.2.x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/curl@8.12.1-4.el10_2.2?arch=x86_64"}}},
          {"category": "product_version", "name": "x", "product": {"name": "x", "product_id": "curl-0:8.12.1-1.el10_0.9.x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/curl@8.12.1-1.el10_0.9?arch=x86_64"}}},
          {"category": "product_version", "name": "x", "product": {"name": "x", "product_id": "curl-0:8.12.1-4.el10_2.2.nv.x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/curl@8.12.1-4.el10_2.2.nv?arch=x86_64"}}},
          {"category": "product_version", "name": "x", "product": {"name": "x", "product_id": "curl-0:7.76.1-31.el9_7.1.x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/curl@7.76.1-31.el9_7.1?arch=x86_64"}}},
          {"category": "product_version", "name": "x", "product": {"name": "x", "product_id": "curl-0:8.17.0-2.hum1.x86_64",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/curl@8.17.0-2.hum1?arch=x86_64"}}}
        ]},
        {"category": "architecture", "name": "src", "branches": [
          {"category": "product_version", "name": "x", "product": {"name": "x", "product_id": "curl-0:8.12.1-4.el10_2.2.src",
            "product_identification_helper": {"purl": "pkg:rpm/redhat/curl@8.12.1-4.el10_2.2?arch=src"}}}
        ]}
      ]
    }],
    "relationships": [
      {"category": "default_component_of", "product_reference": "curl-0:8.12.1-4.el10_2.2.x86_64", "relates_to_product_reference": "AppStream-10.2.Z",
       "full_product_name": {"name": "x", "product_id": "AppStream-10.2.Z:curl-0:8.12.1-4.el10_2.2.x86_64"}},
      {"category": "default_component_of", "product_reference": "curl-0:8.12.1-4.el10_2.2.x86_64", "relates_to_product_reference": "BaseOS-10.2.Z",
       "full_product_name": {"name": "x", "product_id": "BaseOS-10.2.Z:curl-0:8.12.1-4.el10_2.2.x86_64"}},
      {"category": "default_component_of", "product_reference": "curl-0:8.12.1-4.el10_2.2.src", "relates_to_product_reference": "BaseOS-10.2.Z",
       "full_product_name": {"name": "x", "product_id": "BaseOS-10.2.Z:curl-0:8.12.1-4.el10_2.2.src"}},
      {"category": "default_component_of", "product_reference": "curl-0:8.12.1-1.el10_0.9.x86_64", "relates_to_product_reference": "BaseOS-10.0.0.Z.EUS",
       "full_product_name": {"name": "x", "product_id": "BaseOS-10.0.0.Z.EUS:curl-0:8.12.1-1.el10_0.9.x86_64"}},
      {"category": "default_component_of", "product_reference": "curl-0:8.12.1-4.el10_2.2.nv.x86_64", "relates_to_product_reference": "NVIDIA-10",
       "full_product_name": {"name": "x", "product_id": "NVIDIA-10:curl-0:8.12.1-4.el10_2.2.nv.x86_64"}},
      {"category": "default_component_of", "product_reference": "curl-0:7.76.1-31.el9_7.1.x86_64", "relates_to_product_reference": "AppStream-9.7.0.Z.MAIN",
       "full_product_name": {"name": "x", "product_id": "AppStream-9.7.0.Z.MAIN:curl-0:7.76.1-31.el9_7.1.x86_64"}},
      {"category": "default_component_of", "product_reference": "curl-0:8.17.0-2.hum1.x86_64", "relates_to_product_reference": "Red Hat Hardened Images",
       "full_product_name": {"name": "x", "product_id": "Red Hat Hardened Images:curl-0:8.17.0-2.hum1.x86_64"}}
    ]
  },
  "vulnerabilities": [{
    "cve": "CVE-2026-0001",
    "release_date": "2026-11-12T14:15:32+00:00",
    "notes": [{"category": "description", "text": "A flaw was found in curl."}],
    "product_status": {"fixed": [
      "AppStream-10.2.Z:curl-0:8.12.1-4.el10_2.2.x86_64",
      "BaseOS-10.2.Z:curl-0:8.12.1-4.el10_2.2.x86_64",
      "BaseOS-10.2.Z:curl-0:8.12.1-4.el10_2.2.src",
      "BaseOS-10.0.0.Z.EUS:curl-0:8.12.1-1.el10_0.9.x86_64",
      "NVIDIA-10:curl-0:8.12.1-4.el10_2.2.nv.x86_64",
      "AppStream-9.7.0.Z.MAIN:curl-0:7.76.1-31.el9_7.1.x86_64",
      "Red Hat Hardened Images:curl-0:8.17.0-2.hum1.x86_64"
    ]},
    "threats": [{"category": "impact", "details": "Moderate"}]
  }]
}`

func fixedVersions(v common.Vulnerability) map[string][]string {
	out := map[string][]string{}
	for _, f := range v.FixedIn {
		out[f.Feature.Name] = append(out[f.Feature.Name], f.Version.String())
	}
	for _, vers := range out {
		sort.Strings(vers)
	}
	return out
}

func TestParseAdvisorySplitsRHEL10AndHummingbird(t *testing.T) {
	vulns, err := parseAdvisory([]byte(rhel10Advisory))
	require.NoError(t, err)
	require.Len(t, vulns, 2)
	byNS := map[string]common.Vulnerability{}
	for _, v := range vulns {
		require.Equal(t, "CVE-2026-0001", v.Name)
		require.Equal(t, "A flaw was found in curl.", v.Description)
		require.Equal(t, common.Medium, v.Severity)
		for _, f := range v.FixedIn {
			require.Equal(t, v.Namespace, f.Feature.Namespace)
		}
		byNS[v.Namespace] = v
	}

	hb := byNS[hummingbirdNamespace]
	require.Nil(t, hb.CPEs)
	require.Equal(t, map[string][]string{"curl": {"8.17.0-2.hum1"}}, fixedVersions(hb))

	// Each RHEL 10 stream keeps its own fix; NVIDIA, RHEL 9 and src are dropped.
	r10 := byNS[rhel10Namespace]
	require.Equal(t, []string{"cpe:/o:redhat:enterprise_linux:10.2", "cpe:/o:redhat:enterprise_linux_eus:10.0"}, r10.CPEs)
	require.Equal(t, map[string][]string{"curl": {"8.12.1-1.el10_0.9", "8.12.1-4.el10_2.2"}}, fixedVersions(r10))
}

func TestFetchFromDirKeepsRHEL10CaretFixes(t *testing.T) {
	// The only eligible RHEL 10 fixes have a caret, in VERSION or RELEASE.
	body := strings.NewReplacer(
		"curl@8.12.1-4.el10_2.2?arch=x86_64", "curl@0.10.0%5E124.git-4.el10_2.2?arch=x86_64",
		"curl@8.12.1-1.el10_0.9?arch=x86_64", "curl@8.12.1-1.el10_0.9%5Egit1?arch=x86_64",
	).Replace(rhel10Advisory)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "rhsa.json"), []byte(body), 0o644))

	vulns, err := fetchFromDir(dir)
	require.NoError(t, err)
	require.Len(t, vulns, 2)
	require.Equal(t, rhel10Namespace, vulns[0].Namespace)
	require.Equal(t, map[string][]string{"curl": {"0.10.0^124.git-4.el10_2.2", "8.12.1-1.el10_0.9^git1"}}, fixedVersions(vulns[0]))
}

func TestMergeKeepsEveryRHEL10StreamFix(t *testing.T) {
	fix := func(ver, cpe string) common.Vulnerability {
		return common.Vulnerability{Name: "CVE-2026-0001", Namespace: rhel10Namespace, CPEs: []string{cpe},
			FixedIn: []common.FeatureVersion{
				{Feature: common.Feature{Namespace: rhel10Namespace, Name: "curl"}, Version: common.NewVersionUnsafe(ver)},
			}}
	}
	hb := common.Vulnerability{Name: "CVE-2026-0001", Namespace: hummingbirdNamespace, FixedIn: []common.FeatureVersion{
		{Feature: common.Feature{Namespace: hummingbirdNamespace, Name: "curl"}, Version: common.NewVersionUnsafe("8.17.0-2.hum1")},
	}}

	merged := mergeVulnerabilities([]common.Vulnerability{
		fix("8.12.1-4.el10_2.2", "cpe:/o:redhat:enterprise_linux:10.2"),
		hb,
		fix("8.12.1-1.el10_0.9", "cpe:/o:redhat:enterprise_linux_eus:10.0"),
		fix("8.12.1-4.el10_2.2", "cpe:/o:redhat:enterprise_linux:10.3"),
	})
	require.Len(t, merged, 2)
	require.Equal(t, rhel10Namespace, merged[0].Namespace)
	require.Equal(t, hummingbirdNamespace, merged[1].Namespace)
	require.Equal(t, []string{
		"cpe:/o:redhat:enterprise_linux:10.2",
		"cpe:/o:redhat:enterprise_linux:10.3",
		"cpe:/o:redhat:enterprise_linux_eus:10.0",
	}, merged[0].CPEs)
	require.Equal(t, map[string][]string{"curl": {"8.12.1-1.el10_0.9", "8.12.1-4.el10_2.2"}}, fixedVersions(merged[0]))
	require.Nil(t, merged[1].CPEs)
	require.Equal(t, map[string][]string{"curl": {"8.17.0-2.hum1"}}, fixedVersions(merged[1]))
}
