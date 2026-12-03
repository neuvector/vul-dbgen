package apps

import (
	"fmt"
	"io/ioutil"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/vul-dbgen/common"
)

const (
	nginxuri = "http://nginx.org/en/security_advisories.html"
)

// FetchUpdate gets vulnerability updates from the Nginx OVAL definitions.
func nginxUpdate() error {
	vulnerabilities, err := FetchNginxVulnerabilities()
	if err != nil {
		return err
	}
	for _, vulnerability := range vulnerabilities {
		addAppVulMap(vulnerability)
	}
	log.WithFields(log.Fields{"cve": len(vulnerabilities)}).Info("Nginx update")
	return nil
}

// FetchNginxVulnerabilities downloads and parses the Nginx security advisories.
func FetchNginxVulnerabilities() ([]*common.AppModuleVul, error) {
	log.Info("fetching Nginx vulnerabilities")

	r, err := http.Get(nginxuri)
	if err != nil {
		log.Debugf("could not download Nginx's update list: %s", err.Error())
		return nil, err
	}
	defer r.Body.Close()

	body, err := ioutil.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}

	return parseNginxVulnerabilities(string(body))
}

func parseNginxVulnerabilities(body string) ([]*common.AppModuleVul, error) {
	cveNameRegexp := regexp.MustCompile(`">([A-Z0-9\-]+)</a><br>`)
	affectedVerRegexp := regexp.MustCompile(`<br>Vulnerable: ([0-9a-zA-Z\s\/\.\-,]*)`)
	fixedVerRegexp := regexp.MustCompile(`<br>Not vulnerable: ([0-9a-zA-Z\.\+\-,\s]*)<br>`)
	descriptionRegexp := regexp.MustCompile(`<li><p>(.*?)<br>`)
	severityRegexp := regexp.MustCompile(`<br>Severity: <?b?>?(high|major|medium|low)<?/?b?>?<br>`)
	linkRegexp := regexp.MustCompile(`<a href="([^"]*)">Advisory`)

	vulnerabilities := make([]*common.AppModuleVul, 0)
	for _, cve := range strings.Split(body, "</p></li>") {
		match := descriptionRegexp.FindAllStringSubmatch(cve, -1)
		if len(match) == 0 {
			log.WithFields(log.Fields{"cve": cve}).Info("Not match Description")
			continue
		}
		description := match[0][1]

		match = cveNameRegexp.FindAllStringSubmatch(cve, -1)
		if len(match) == 0 {
			log.WithFields(log.Fields{"cve": cve}).Info("Not match name")
			continue
		}
		name := match[0][1]

		match = affectedVerRegexp.FindAllStringSubmatch(cve, -1)
		if len(match) == 0 {
			log.WithFields(log.Fields{"cve": cve}).Info("Not match affectedVer")
			continue
		}
		affectedVer := match[0][1]
		if affectedVer == "" {
			log.WithFields(log.Fields{"cve": cve}).Info("no affected version found")
			continue
		}

		fixedVer := ""
		if match = fixedVerRegexp.FindAllStringSubmatch(cve, -1); len(match) > 0 {
			fixedVer = match[0][1]
		}

		modVul := common.AppModuleVul{
			VulName:     name,
			AppName:     "nginx",
			ModuleName:  "nginx",
			Description: description,
			Severity:    common.Unknown,
			AffectedVer: getAffectedVersion(affectedVer, fixedVer),
			FixedVer:    getFixedVersion(fixedVer),
			CVEs:        []string{name},
		}
		if match = severityRegexp.FindAllStringSubmatch(cve, -1); len(match) > 0 {
			severity := strings.Replace(match[0][1], "major", string(common.High), -1)
			severity = strings.Replace(severity, "medium", string(common.Medium), -1)
			severity = strings.Replace(severity, "low", string(common.Low), -1)
			modVul.Severity = common.Priority(severity)
		}
		if match = linkRegexp.FindAllStringSubmatch(cve, -1); len(match) > 0 {
			modVul.Link = match[0][1]
		}

		vulnerabilities = append(vulnerabilities, &modVul)
	}
	if len(vulnerabilities) == 0 {
		log.Error("Nginx update CVE FAIL")
		return nil, fmt.Errorf("Nginx update CVE FAIL")
	}
	return vulnerabilities, nil
}

// 0.6.18-1.9.9
// 1.1.4-1.2.8, 1.3.9-1.4.0
var versionAffectedRegexp1 = regexp.MustCompile(`([0-9\.]+)\-([0-9\.]+)`)
var versionAffectedRegexp2 = regexp.MustCompile(`([0-9\.]+)`)

func getAffectedVersion(affected, fixed string) []common.AppModuleVersion {
	if strings.Contains(affected, "all") {
		return []common.AppModuleVersion{{OpCode: "", Version: "All"}}
	}

	matches := versionAffectedRegexp1.FindAllStringSubmatch(affected, -1)
	if len(matches) == 1 {
		if versions := splitNginxBranches(matches[0][1], matches[0][2], fixed); len(versions) > 0 {
			return versions
		}
	}

	modVerArr := make([]common.AppModuleVersion, 0)
	for i, s := range matches {
		if len(s) != 3 {
			continue
		}
		if i > 0 {
			modVerArr = append(modVerArr, common.AppModuleVersion{OpCode: "orgteq", Version: s[1]})
		} else {
			modVerArr = append(modVerArr, common.AppModuleVersion{OpCode: "gteq", Version: s[1]})
		}
		modVerArr = append(modVerArr, common.AppModuleVersion{OpCode: "lteq", Version: s[2]})
	}
	if len(modVerArr) == 0 {
		for _, s := range versionAffectedRegexp2.FindAllStringSubmatch(affected, -1) {
			if len(s) == 2 {
				modVerArr = append(modVerArr, common.AppModuleVersion{OpCode: "", Version: s[1]})
			}
		}
	}
	return modVerArr
}

type nginxVersion struct {
	major int
	minor int
	patch int
	value string
}

func splitNginxBranches(first, last, fixed string) []common.AppModuleVersion {
	start, ok := parseNginxVersion(first)
	if !ok {
		return nil
	}
	end, ok := parseNginxVersion(last)
	if !ok {
		return nil
	}

	branches := make(map[[2]int]nginxVersion)
	for _, match := range versionFixedRegexp.FindAllStringSubmatch(fixed, -1) {
		if len(match) != 2 {
			continue
		}
		version, ok := parseNginxVersion(strings.TrimSuffix(match[1], "+"))
		if !ok || compareNginxBranches(version, start) < 0 || compareNginxBranches(version, end) > 0 {
			continue
		}
		branch := [2]int{version.major, version.minor}
		if current, ok := branches[branch]; !ok || version.patch < current.patch {
			branches[branch] = version
		}
	}
	if len(branches) < 2 {
		return nil
	}

	versions := make([]nginxVersion, 0, len(branches))
	for _, version := range branches {
		versions = append(versions, version)
	}
	sort.Slice(versions, func(i, j int) bool {
		return compareNginxVersions(versions[i], versions[j]) < 0
	})

	affected := make([]common.AppModuleVersion, 0, len(versions)*2)
	for i, version := range versions {
		lower := first
		opcode := "gteq"
		if i > 0 {
			lower = strconv.Itoa(version.major) + "." + strconv.Itoa(version.minor) + ".0"
			opcode = "orgteq"
		}
		affected = append(affected, common.AppModuleVersion{OpCode: opcode, Version: lower})
		if i == len(versions)-1 {
			affected = append(affected, common.AppModuleVersion{OpCode: "lteq", Version: last})
		} else {
			affected = append(affected, common.AppModuleVersion{OpCode: "lt", Version: version.value})
		}
	}
	return affected
}

func parseNginxVersion(value string) (nginxVersion, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return nginxVersion{}, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return nginxVersion{}, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return nginxVersion{}, false
	}
	patch, err := strconv.Atoi(parts[2])
	if err != nil {
		return nginxVersion{}, false
	}
	return nginxVersion{major: major, minor: minor, patch: patch, value: value}, true
}

func compareNginxVersions(left, right nginxVersion) int {
	if branchCompare := compareNginxBranches(left, right); branchCompare != 0 {
		return branchCompare
	}
	return left.patch - right.patch
}

func compareNginxBranches(left, right nginxVersion) int {
	if left.major != right.major {
		return left.major - right.major
	}
	return left.minor - right.minor
}

var versionFixedRegexp = regexp.MustCompile(`([0-9\.\+]+)`)

func getFixedVersion(str string) []common.AppModuleVersion {
	modVerArr := make([]common.AppModuleVersion, 0)
	if strings.Contains(str, "none") {
		mv := common.AppModuleVersion{OpCode: "", Version: "None"}
		modVerArr = append(modVerArr, mv)
		return modVerArr
	}
	match := versionFixedRegexp.FindAllStringSubmatch(str, -1)
	for _, s := range match {
		if len(s) == 2 {
			v := strings.Replace(s[1], "+", "", -1)
			mv := common.AppModuleVersion{OpCode: "gteq", Version: v}
			modVerArr = append(modVerArr, mv)
		}
	}
	return modVerArr

}
