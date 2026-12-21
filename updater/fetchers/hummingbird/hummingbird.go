// Package hummingbird parses Red Hat CSAF advisories for Red Hat Hardened
// Images (Project Hummingbird). The feed is a directory of CSAF v2 JSON files
// published by the release repo under vul-source/hummingbird/.
//
// Reference: https://security.access.redhat.com/data/csaf/v2/advisories/
package hummingbird

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/vul-dbgen/common"
	"github.com/vul-dbgen/updater"
)

const (
	namespace   = "hummingbird:rolling"
	sourceDir   = "hummingbird"
	platformCPE = "cpe:/a:redhat:hummingbird"
	cveURL      = "https://access.redhat.com/security/cve/"
)

type HummingbirdFetcher struct{}

func init() {
	updater.RegisterFetcher("hummingbird", &HummingbirdFetcher{})
}

func (f *HummingbirdFetcher) FetchUpdate() (resp updater.FetcherResponse, err error) {
	log.WithField("package", "Hummingbird").Info("Start fetching vulnerabilities")

	vulns, err := fetchFromDir(common.CVESourceRoot + sourceDir)
	if err != nil {
		return resp, err
	}
	if len(vulns) == 0 {
		return resp, fmt.Errorf("no hummingbird vulnerabilities found in %s%s", common.CVESourceRoot, sourceDir)
	}
	resp.Vulnerabilities = vulns

	log.WithFields(log.Fields{"Vulnerabilities": len(resp.Vulnerabilities)}).Info("fetching hummingbird done")
	return resp, nil
}

func (f *HummingbirdFetcher) Clean() {}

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
			log.WithFields(log.Fields{"file": path, "error": err}).Warn("Failed to parse Hummingbird CSAF advisory")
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

// parseAdvisory returns one vulnerability per CVE fixed in a Hummingbird binary RPM.
func parseAdvisory(body []byte) ([]common.Vulnerability, error) {
	var adv csafAdvisory
	if err := json.Unmarshal(body, &adv); err != nil {
		return nil, err
	}

	platforms := make(map[string]struct{})
	purls := make(map[string]string)
	var walk func([]csafBranch)
	walk = func(branches []csafBranch) {
		for _, b := range branches {
			if p := b.Product; p != nil {
				if strings.HasPrefix(p.Helper.CPE, platformCPE) {
					platforms[p.ProductID] = struct{}{}
				}
				if p.Helper.PURL != "" {
					purls[p.ProductID] = p.Helper.PURL
				}
			}
			walk(b.Branches)
		}
	}
	walk(adv.ProductTree.Branches)

	// Map "<platform>:<component>" product IDs to the component purl.
	components := make(map[string]string)
	for _, r := range adv.ProductTree.Relationships {
		if _, ok := platforms[r.RelatesTo]; !ok {
			continue
		}
		if purl, ok := purls[r.ProductReference]; ok {
			components[r.FullProductName.ProductID] = purl
		}
	}

	var vulns []common.Vulnerability
	for _, av := range adv.Vulnerabilities {
		if !strings.HasPrefix(av.CVE, "CVE-") {
			continue
		}
		seen := make(map[string]struct{})
		var fixedIn []common.FeatureVersion
		for _, id := range av.ProductStatus.Fixed {
			purl, ok := components[id]
			if !ok {
				continue
			}
			name, version, ok := parseBinaryRPMPurl(purl)
			if !ok {
				continue
			}
			if _, ok := seen[name+"@"+version]; ok {
				continue
			}
			ver, err := common.NewVersion(version)
			if err != nil {
				log.WithFields(log.Fields{"cve": av.CVE, "purl": purl, "error": err}).Warn("Failed to parse Hummingbird fixed version")
				continue
			}
			seen[name+"@"+version] = struct{}{}
			fixedIn = append(fixedIn, common.FeatureVersion{
				Feature: common.Feature{Namespace: namespace, Name: name},
				Version: ver,
			})
		}
		if len(fixedIn) == 0 {
			continue
		}

		v := common.Vulnerability{
			Name:        av.CVE,
			Namespace:   namespace,
			Link:        cveURL + av.CVE,
			IssuedDate:  av.ReleaseDate,
			LastModDate: adv.Document.Tracking.CurrentReleaseDate,
			FixedIn:     fixedIn,
		}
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
		vulns = append(vulns, v)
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

// mergeVulnerabilities collapses the same CVE across advisories. Hummingbird
// is a rolling release, so the earliest fixed version of a package is the fix.
func mergeVulnerabilities(vulns []common.Vulnerability) []common.Vulnerability {
	byCVE := make(map[string]*common.Vulnerability)
	fixes := make(map[string]map[string]common.FeatureVersion)
	for _, v := range vulns {
		m, ok := byCVE[v.Name]
		if !ok {
			cp := v
			cp.FixedIn = nil
			byCVE[v.Name] = &cp
			fixes[v.Name] = make(map[string]common.FeatureVersion)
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
		for _, fv := range v.FixedIn {
			if cur, ok := fixes[v.Name][fv.Feature.Name]; !ok || compareRPMVersion(fv.Version.String(), cur.Version.String()) < 0 {
				fixes[v.Name][fv.Feature.Name] = fv
			}
		}
	}

	out := make([]common.Vulnerability, 0, len(byCVE))
	for name, v := range byCVE {
		for _, fv := range fixes[name] {
			v.FixedIn = append(v.FixedIn, fv)
		}
		sort.Slice(v.FixedIn, func(i, j int) bool { return v.FixedIn[i].Feature.Name < v.FixedIn[j].Feature.Name })
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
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
