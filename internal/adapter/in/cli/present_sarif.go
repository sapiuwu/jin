package cli

import (
	"strconv"
	"strings"
	"time"

	"github.com/aliftech/jin/internal/domain"
	"github.com/aliftech/jin/internal/port/in"
	"github.com/aliftech/jin/internal/version"
)

// sarifSchema is the canonical SARIF 2.1.0 schema URL.
const sarifSchema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json"

// sarifInformationURI points at the project, surfaced in the SARIF driver so
// consumers can link findings back to Jin.
const sarifInformationURI = "https://github.com/sapiuwu/jin"

// ---------------------------------------------------------------------------
// SARIF 2.1.0 document model (only the fields Jin actually emits)
// ---------------------------------------------------------------------------

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool              sarifTool               `json:"tool"`
	Invocations       []sarifInvocation       `json:"invocations,omitempty"`
	AutomationDetails *sarifAutomationDetails `json:"automationDetails,omitempty"`
	Results           []sarifResult           `json:"results,omitempty"`
}

type sarifAutomationDetails struct {
	ID string `json:"id"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool              `json:"executionSuccessful"`
	EndTimeUTC          string            `json:"endTimeUtc,omitempty"`
	WorkingDirectory    *sarifArtifactLoc `json:"workingDirectory,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  *sarifText     `json:"fullDescription,omitempty"`
	Help             *sarifText     `json:"help,omitempty"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	Tags             []string `json:"tags,omitempty"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level,omitempty"`
	Kind                string            `json:"kind,omitempty"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
}

type sarifArtifactLoc struct {
	URI string `json:"uri"`
}

// ---------------------------------------------------------------------------
// Builder: accumulates rules and results into a single SARIF run
// ---------------------------------------------------------------------------

// sarifBuilder assembles one SARIF run, deduplicating rules by ID and
// attaching the required locations / fingerprints / automation metadata.
type sarifBuilder struct {
	category string
	rules    []sarifRule
	seenRule map[string]bool
	results  []sarifResult
}

func newSARIFBuilder(category string) *sarifBuilder {
	return &sarifBuilder{category: category, seenRule: map[string]bool{}}
}

// addRule registers a rule once, keyed by ID. Re-registration is a no-op so
// two findings sharing a rule never produce duplicate rules[] entries.
func (b *sarifBuilder) addRule(r sarifRule) {
	if b.seenRule[r.ID] {
		return
	}
	b.seenRule[r.ID] = true
	b.rules = append(b.rules, r)
}

// addResult appends a result. The physical location defaults to the scanned
// target URI when the caller does not supply one.
func (b *sarifBuilder) addResult(res sarifResult, targetURI string) {
	if targetURI != "" && len(res.Locations) == 0 {
		res.Locations = []sarifLocation{
			{PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLoc{URI: targetURI},
			}},
		}
	}
	if res.PartialFingerprints == nil {
		// A stable per-finding key lets SARIF consumers (GitHub code
		// scanning) match the same alert across runs instead of opening a
		// new one every time.
		res.PartialFingerprints = map[string]string{
			"jin/v1": res.RuleID + "\x00" + targetURI,
		}
	}
	b.results = append(b.results, res)
}

// build renders the accumulated state into a SARIF document.
func (b *sarifBuilder) build() sarifDoc {
	run := sarifRun{
		Tool: sarifTool{
			Driver: sarifDriver{
				Name:           "jin",
				Version:        version.Version,
				InformationURI: sarifInformationURI,
				Rules:          b.rules,
			},
		},
		Invocations: []sarifInvocation{{
			ExecutionSuccessful: true,
			EndTimeUTC:          time.Now().UTC().Format(time.RFC3339),
		}},
		AutomationDetails: &sarifAutomationDetails{ID: "jin/" + b.category},
		Results:           b.results,
	}
	return sarifDoc{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
}

// ---------------------------------------------------------------------------
// Renderers
// ---------------------------------------------------------------------------

// renderSARIF converts a server-info scan (its security report) into a SARIF
// document and writes it as JSON.
func (a *App) renderSARIF(res *in.ServerInfoResult) error {
	b := newSARIFBuilder("info")
	target := ""
	if res != nil && res.Info != nil {
		target = res.Info.URL
	}
	if res != nil && res.Security != nil {
		addSecurityChecks(b, res.Security, target)
	}
	return a.emitJSON(b.build())
}

// renderTechStackSARIF emits detected CVEs as SARIF findings, one rule per
// CVE with its CVSS-derived severity, plus a rule for the technologies that
// have no known advisories only when a CVE cross-reference ran.
func (a *App) renderTechStackSARIF(res *in.TechStackResult) error {
	b := newSARIFBuilder("tech-stack")
	target := ""
	if res != nil && res.Info != nil {
		target = res.Info.URL
	}
	if res != nil {
		addCVEFindings(b, res.Info, target)
	}
	return a.emitJSON(b.build())
}

// renderPortsSARIF emits one result per open port.
func (a *App) renderPortsSARIF(res *in.PortScanResult) error {
	b := newSARIFBuilder("ports")
	if res != nil {
		addOpenPorts(b, res.Results)
	}
	return a.emitJSON(b.build())
}

// renderScanSARIF merges the security checks, CVE findings, and open ports
// of a combined scan into a single SARIF run.
func (a *App) renderScanSARIF(res *in.FullScanResult) error {
	b := newSARIFBuilder("scan")
	target := ""
	if res != nil && res.Info != nil && res.Info.Info != nil {
		target = res.Info.Info.URL
	}
	if res != nil && res.Info != nil && res.Info.Security != nil {
		addSecurityChecks(b, res.Info.Security, target)
	}
	if res != nil && res.Ports != nil {
		addOpenPorts(b, res.Ports.Results)
	}
	if res != nil && res.TechStack != nil {
		addCVEFindings(b, res.TechStack.Info, target)
	}
	return a.emitJSON(b.build())
}

// ---------------------------------------------------------------------------
// Finding sources
// ---------------------------------------------------------------------------

// portRuleID is the rule id for open-port findings.
const portRuleID = "jin/open-port"

func addSecurityChecks(b *sarifBuilder, report *domain.SecurityReport, target string) {
	for _, c := range report.Checks {
		b.addRule(sarifRule{
			ID:               c.Name,
			Name:             c.Name,
			ShortDescription: sarifText{Text: c.Name},
			FullDescription:  &sarifText{Text: detailOr(c.Detail, c.Name)},
			Help:             &sarifText{Text: "See the server's response headers and TLS configuration for remediation guidance."},
			Properties: sarifRuleProps{
				Tags:             []string{"security", c.Severity},
				SecuritySeverity: severityToScore(c.Severity),
			},
		})

		res := sarifResult{
			RuleID:  c.Name,
			Message: sarifText{Text: detailOr(c.Detail, c.Name)},
		}
		if c.Passed {
			// Passed checks are reported as kind "pass" (not a finding) so
			// consumers can distinguish them from actionable alert levels.
			res.Kind = "pass"
		} else {
			res.Level = sarifLevel(c)
		}
		b.addResult(res, target)
	}
}

func addCVEFindings(b *sarifBuilder, info *domain.TechStackInfo, target string) {
	if info == nil {
		return
	}
	for _, tech := range info.Technologies {
		for _, cve := range tech.CVEs {
			ruleID := "jin/" + cve.ID
			b.addRule(sarifRule{
				ID:               ruleID,
				Name:             cve.ID,
				ShortDescription: sarifText{Text: cve.ID + " in " + tech.Name},
				FullDescription:  &sarifText{Text: cveDescription(cve, tech.Name, tech.Version)},
				Help:             &sarifText{Text: cveHelp(cve)},
				HelpURI:          cve.URL,
				Properties: sarifRuleProps{
					Tags:             cveTags(cve),
					SecuritySeverity: severityToScore(cve.Severity),
				},
			})
			b.addResult(sarifResult{
				RuleID:  ruleID,
				Level:   cveLevel(cve),
				Message: sarifText{Text: cveDescription(cve, tech.Name, tech.Version)},
			}, target)
		}
	}
}

func addOpenPorts(b *sarifBuilder, ports []domain.PortInfo) {
	for _, p := range filterOpen(ports) {
		ruleID := portRuleID
		b.addRule(sarifRule{
			ID:               ruleID,
			Name:             "Open Port",
			ShortDescription: sarifText{Text: "An open TCP port is reachable"},
			FullDescription:  &sarifText{Text: "A reachable open port expands the target's attack surface; review whether the exposed service is intended to be public."},
			Help:             &sarifText{Text: "Close or firewall services that do not need to be publicly reachable."},
			Properties: sarifRuleProps{
				Tags:             []string{"security", "network", "attack-surface"},
				SecuritySeverity: "3.0",
			},
		})
		label := p.Service
		if label == "" {
			label = "unknown service"
		}
		b.addResult(sarifResult{
			RuleID:  ruleID,
			Level:   "note",
			Message: sarifText{Text: "Open port " + strconv.Itoa(p.Port) + " (" + label + ")"},
		}, "")
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// severityToScore maps Jin's qualitative severity to a SARIF
// security-severity score (0.0–10.0).
func severityToScore(sev string) string {
	switch strings.ToLower(sev) {
	case domain.SeverityCritical:
		return "9.8"
	case domain.SeverityHigh:
		return "7.5"
	case domain.SeverityMedium:
		return "5.0"
	case domain.SeverityLow:
		return "3.0"
	default:
		return "5.0"
	}
}

func sarifLevel(c domain.CheckResult) string {
	switch strings.ToLower(c.Severity) {
	case domain.SeverityCritical, domain.SeverityHigh:
		return "error"
	case domain.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func cveLevel(c domain.CVE) string {
	if c.KnownExploited {
		return "error"
	}
	switch strings.ToLower(c.Severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func cveTags(c domain.CVE) []string {
	tags := []string{"security", "cve"}
	if c.KnownExploited {
		tags = append(tags, "exploited", "kev")
	}
	return tags
}

// cveDescription renders a one-line human summary of a CVE in the context of
// the technology and version where it was detected.
func cveDescription(c domain.CVE, tech, ver string) string {
	desc := c.ID + " affects " + tech
	if ver != "" {
		desc += " " + ver
	}
	if c.Severity != "" {
		desc += " (" + c.Severity + ")"
	}
	if c.KnownExploited {
		desc += " — known exploited in the wild"
	}
	return desc
}

func cveHelp(c domain.CVE) string {
	var sb strings.Builder
	sb.WriteString("Advisory: " + c.URL)
	if c.Published != "" {
		sb.WriteString("\nPublished: " + c.Published)
	}
	if c.KnownExploited {
		sb.WriteString("\nCISA KEV: confirmed exploited in the wild.")
		if c.KEV != nil && c.KEV.RequiredAction != "" {
			sb.WriteString("\nRequired action: " + c.KEV.RequiredAction)
			if c.KEV.DueDate != "" {
				sb.WriteString(" (due " + c.KEV.DueDate + ")")
			}
		}
	}
	for _, r := range c.References {
		sb.WriteString("\nExploit reference: " + r)
	}
	return sb.String()
}

func detailOr(detail, fallback string) string {
	if strings.TrimSpace(detail) == "" {
		return fallback
	}
	return detail
}
