// Package redhat_csaf parses Red Hat CSAF advisories for Red Hat Hardened
// Images (Project Hummingbird) and RHEL 10, which has no OVAL feed. The feed is
// a directory of CSAF v2 JSON files published by the release repo under
// vul-source/redhat_csaf/.
//
// Reference: https://security.access.redhat.com/data/csaf/v2/advisories/
package redhat_csaf

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/vul-dbgen/common"
	"github.com/vul-dbgen/updater"
)

const (
	hummingbirdNamespace = common.RedHatCSAFHummingbirdNamespace
	rhel10Namespace      = common.RedHatCSAFRHEL10Namespace
	sourceDir            = "redhat_csaf"
	hummingbirdCPE       = "cpe:/a:redhat:hummingbird"
	cveURL               = "https://access.redhat.com/security/cve/"
)

// rhel10CPE matches RHEL 10 base products in the mainline and extended update
// streams. Layered products such as enterprise_linux_nvidia or ::fastdatapath
// ship their own builds and are excluded.
var rhel10CPE = regexp.MustCompile(`^cpe:/[ao]:redhat:enterprise_linux(_(eus|aus|e4s|e2s|e6s|tus))?:10(\.\d+)?(::(baseos|appstream|crb))?$`)

// productNamespace returns the namespace for a CSAF product CPE, or "" if the
// product is not covered by this feed.
func productNamespace(cpe string) string {
	switch {
	case strings.HasPrefix(cpe, hummingbirdCPE):
		return hummingbirdNamespace
	case rhel10CPE.MatchString(cpe):
		return rhel10Namespace
	}
	return ""
}

type RedHatCSAFFetcher struct{}

func init() {
	updater.RegisterFetcher("redhat_csaf", &RedHatCSAFFetcher{})
}

func (f *RedHatCSAFFetcher) FetchUpdate() (resp updater.FetcherResponse, err error) {
	log.WithField("package", "RedHatCSAF").Info("Start fetching vulnerabilities")

	vulns, err := fetchFromDir(common.CVESourceRoot + sourceDir)
	if err != nil {
		return resp, err
	}
	if len(vulns) == 0 {
		return resp, fmt.Errorf("no redhat_csaf vulnerabilities found in %s%s", common.CVESourceRoot, sourceDir)
	}
	resp.Vulnerabilities = vulns

	log.WithFields(log.Fields{"Vulnerabilities": len(resp.Vulnerabilities)}).Info("fetching redhat_csaf done")
	return resp, nil
}

func (f *RedHatCSAFFetcher) Clean() {}

type csafProduct struct {
	ProductID string `json:"product_id"`
	Helper    struct {
		CPE  string `json:"cpe"`
		PURL string `json:"purl"`
	} `json:"product_identification_helper"`
}

type csafBranch struct {
	Product  *csafProduct `json:"product"`
	Branches []csafBranch `json:"branches"`
}

type csafAdvisory struct {
	Document struct {
		Tracking struct {
			CurrentReleaseDate time.Time `json:"current_release_date"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches      []csafBranch `json:"branches"`
		Relationships []struct {
			ProductReference string `json:"product_reference"`
			RelatesTo        string `json:"relates_to_product_reference"`
			FullProductName  struct {
				ProductID string `json:"product_id"`
			} `json:"full_product_name"`
		} `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE         string    `json:"cve"`
		ReleaseDate time.Time `json:"release_date"`
		Notes       []struct {
			Category string `json:"category"`
			Text     string `json:"text"`
		} `json:"notes"`
		ProductStatus struct {
			Fixed []string `json:"fixed"`
		} `json:"product_status"`
		Threats []struct {
			Category string `json:"category"`
			Details  string `json:"details"`
		} `json:"threats"`
		Scores []struct {
			CVSSv3 *struct {
				BaseScore    float64 `json:"baseScore"`
				VectorString string  `json:"vectorString"`
			} `json:"cvss_v3"`
		} `json:"scores"`
	} `json:"vulnerabilities"`
}

// fetchFromDir parses every CSAF JSON file under dir and merges the results.
func fetchFromDir(dir string) ([]common.Vulnerability, error) {
	var all []common.Vulnerability
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".json") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		vulns, err := parseAdvisory(body)
		if err != nil {
			log.WithFields(log.Fields{"file": path, "error": err}).Warn("Failed to parse Red Hat CSAF advisory")
			return nil
		}
		all = append(all, vulns...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return mergeVulnerabilities(all), nil
}

// parseAdvisory returns one vulnerability per CVE and namespace for CVEs fixed
// in a Hummingbird or RHEL 10 binary RPM. RHEL 10 vulnerabilities carry the
// CPEs of the products that ship the fix, so the scanner can match by stream.
func parseAdvisory(body []byte) ([]common.Vulnerability, error) {
	var adv csafAdvisory
	if err := json.Unmarshal(body, &adv); err != nil {
		return nil, err
	}

	type platform struct{ namespace, cpe string }
	platforms := make(map[string]platform)
	purls := make(map[string]string)
	var walk func([]csafBranch)
	walk = func(branches []csafBranch) {
		for _, b := range branches {
			if p := b.Product; p != nil {
				if ns := productNamespace(p.Helper.CPE); ns != "" {
					platforms[p.ProductID] = platform{namespace: ns, cpe: p.Helper.CPE}
				}
				if p.Helper.PURL != "" {
					purls[p.ProductID] = p.Helper.PURL
				}
			}
			walk(b.Branches)
		}
	}
	walk(adv.ProductTree.Branches)

	// Map "<platform>:<component>" product IDs to the component purl and platform.
	type component struct {
		purl string
		platform
	}
	components := make(map[string]component)
	for _, r := range adv.ProductTree.Relationships {
		pl, ok := platforms[r.RelatesTo]
		if !ok {
			continue
		}
		if purl, ok := purls[r.ProductReference]; ok {
			components[r.FullProductName.ProductID] = component{purl: purl, platform: pl}
		}
	}

	var vulns []common.Vulnerability
	for _, av := range adv.Vulnerabilities {
		if !strings.HasPrefix(av.CVE, "CVE-") {
			continue
		}
		byNS := make(map[string]*common.Vulnerability)
		seen := make(map[string]struct{})
		for _, id := range av.ProductStatus.Fixed {
			c, ok := components[id]
			if !ok {
				continue
			}
			name, version, ok := parseBinaryRPMPurl(c.purl)
			if !ok {
				continue
			}
			ver, err := common.NewVersion(version)
			if err != nil {
				log.WithFields(log.Fields{"cve": av.CVE, "purl": c.purl, "error": err}).Warn("Failed to parse Red Hat CSAF fixed version")
				continue
			}
			v, ok := byNS[c.namespace]
			if !ok {
				v = &common.Vulnerability{Name: av.CVE, Namespace: c.namespace}
				byNS[c.namespace] = v
			}
			if c.namespace == rhel10Namespace && !slices.Contains(v.CPEs, c.cpe) {
				v.CPEs = append(v.CPEs, c.cpe)
			}
			key := c.namespace + ":" + name + "@" + version
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			v.FixedIn = append(v.FixedIn, common.FeatureVersion{
				Feature: common.Feature{Namespace: c.namespace, Name: name},
				Version: ver,
			})
		}

		for _, v := range byNS {
			v.Link = cveURL + av.CVE
			v.IssuedDate = av.ReleaseDate
			v.LastModDate = adv.Document.Tracking.CurrentReleaseDate
			sort.Strings(v.CPEs)
			for _, n := range av.Notes {
				if n.Category == "description" {
					v.Description = n.Text
					break
				}
			}
			for _, t := range av.Threats {
				if t.Category == "impact" {
					v.FeedRating = t.Details
					v.Severity = severity(t.Details)
					break
				}
			}
			for _, s := range av.Scores {
				if s.CVSSv3 != nil && s.CVSSv3.BaseScore > v.CVSSv3.Score {
					v.CVSSv3 = common.CVSS{Score: s.CVSSv3.BaseScore, Vectors: s.CVSSv3.VectorString}
				}
			}
			vulns = append(vulns, *v)
		}
	}
	return vulns, nil
}

// parseBinaryRPMPurl extracts the package name and "[epoch:]version-release"
// from an RPM purl. Source RPMs and non-RPM purls are rejected.
func parseBinaryRPMPurl(purl string) (string, string, bool) {
	rest, ok := strings.CutPrefix(purl, "pkg:rpm/")
	if !ok {
		return "", "", false
	}
	rest, _, _ = strings.Cut(rest, "#")
	path, query, _ := strings.Cut(rest, "?")

	nameVer := path[strings.LastIndex(path, "/")+1:]
	at := strings.LastIndex(nameVer, "@")
	if at <= 0 || at == len(nameVer)-1 {
		return "", "", false
	}
	name, err := url.PathUnescape(nameVer[:at])
	if err != nil {
		return "", "", false
	}
	version, err := url.PathUnescape(nameVer[at+1:])
	if err != nil {
		return "", "", false
	}

	qualifiers, err := url.ParseQuery(query)
	if err != nil || qualifiers.Get("arch") == "src" {
		return "", "", false
	}
	if epoch := qualifiers.Get("epoch"); epoch != "" && epoch != "0" {
		version = epoch + ":" + version
	}
	return name, version, true
}

// mergeVulnerabilities collapses the same CVE and namespace across advisories.
// Hummingbird is a rolling release, so the earliest fixed version of a package
// is the fix. RHEL 10 streams (10.N mainline, EUS, ...) ship separate builds, so
// every distinct fix is kept together with the union of the stream CPEs.
func mergeVulnerabilities(vulns []common.Vulnerability) []common.Vulnerability {
	byKey := make(map[string]*common.Vulnerability)
	fixes := make(map[string]map[string]common.FeatureVersion)
	for _, v := range vulns {
		key := v.Namespace + ":" + v.Name
		m, ok := byKey[key]
		if !ok {
			cp := v
			cp.FixedIn = nil
			cp.CPEs = nil
			byKey[key] = &cp
			fixes[key] = make(map[string]common.FeatureVersion)
			m = &cp
		} else {
			if v.Severity.Compare(m.Severity) > 0 {
				m.Severity, m.FeedRating = v.Severity, v.FeedRating
			}
			if v.CVSSv3.Score > m.CVSSv3.Score {
				m.CVSSv3 = v.CVSSv3
			}
			if m.Description == "" {
				m.Description = v.Description
			}
			if m.IssuedDate.IsZero() || (!v.IssuedDate.IsZero() && v.IssuedDate.Before(m.IssuedDate)) {
				m.IssuedDate = v.IssuedDate
			}
			if v.LastModDate.After(m.LastModDate) {
				m.LastModDate = v.LastModDate
			}
		}
		for _, c := range v.CPEs {
			if !slices.Contains(m.CPEs, c) {
				m.CPEs = append(m.CPEs, c)
			}
		}
		for _, fv := range v.FixedIn {
			if v.Namespace != hummingbirdNamespace {
				fixes[key][fv.Feature.Name+"@"+fv.Version.String()] = fv
			} else if cur, ok := fixes[key][fv.Feature.Name]; !ok || compareRPMVersion(fv.Version.String(), cur.Version.String()) < 0 {
				fixes[key][fv.Feature.Name] = fv
			}
		}
	}

	out := make([]common.Vulnerability, 0, len(byKey))
	for key, v := range byKey {
		for _, fv := range fixes[key] {
			v.FixedIn = append(v.FixedIn, fv)
		}
		sort.Slice(v.FixedIn, func(i, j int) bool {
			a, b := v.FixedIn[i], v.FixedIn[j]
			if a.Feature.Name != b.Feature.Name {
				return a.Feature.Name < b.Feature.Name
			}
			return compareRPMVersion(a.Version.String(), b.Version.String()) < 0
		})
		sort.Strings(v.CPEs)
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Namespace < out[j].Namespace
	})
	return out
}

func severity(impact string) common.Priority {
	switch strings.ToLower(impact) {
	case "low":
		return common.Low
	case "moderate":
		return common.Medium
	case "important":
		return common.High
	case "critical":
		return common.Critical
	default:
		return common.Unknown
	}
}
