package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/aliftech/jin/internal/domain"
	"github.com/aliftech/jin/internal/port/in"
)

// newTestApp returns an App writing to an in-memory buffer.
func newTestApp() (*App, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	a := &App{out: buf, errOut: buf, color: false, format: "table", baseCtx: contextTODO()}
	return a, buf
}

func contextTODO() context.Context { return context.Background() }

func mustDecode(t *testing.T, buf *bytes.Buffer) sarifDoc {
	t.Helper()
	var doc sarifDoc
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, buf.String())
	}
	if doc.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(doc.Runs))
	}
	return doc
}

func TestRenderSARIFIncludesRequiredElements(t *testing.T) {
	a, buf := newTestApp()
	res := &in.ServerInfoResult{
		Info: &domain.ServerInfo{URL: "https://example.com"},
		Security: &domain.SecurityReport{
			Score: 80,
			Grade: "B",
			Checks: []domain.CheckResult{
				{Name: "HSTS", Passed: false, Severity: domain.SeverityHigh, Detail: "missing Strict-Transport-Security"},
				{Name: "X-Frame-Options", Passed: true, Severity: domain.SeverityLow, Detail: "present"},
			},
		},
	}
	if err := a.renderSARIF(res); err != nil {
		t.Fatalf("renderSARIF: %v", err)
	}
	doc := mustDecode(t, buf)
	run := doc.Runs[0]

	if run.Tool.Driver.InformationURI == "" {
		t.Error("driver.informationUri is empty")
	}
	if run.AutomationDetails == nil || run.AutomationDetails.ID != "jin/info" {
		t.Errorf("automationDetails = %+v, want jin/info", run.AutomationDetails)
	}
	if len(run.Invocations) != 1 || !run.Invocations[0].ExecutionSuccessful {
		t.Errorf("invocations = %+v, want one successful invocation", run.Invocations)
	}
	if len(run.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(run.Results))
	}

	finding := run.Results[0]
	if finding.Level != "error" {
		t.Errorf("failed high check level = %q, want error", finding.Level)
	}
	if len(finding.Locations) != 1 || finding.Locations[0].PhysicalLocation.ArtifactLocation.URI != "https://example.com" {
		t.Errorf("location uri missing or wrong: %+v", finding.Locations)
	}
	if finding.PartialFingerprints["jin/v1"] == "" {
		t.Error("partialFingerprints missing")
	}

	passed := run.Results[1]
	if passed.Kind != "pass" {
		t.Errorf("passed check kind = %q, want pass", passed.Kind)
	}
	if passed.Level != "" {
		t.Errorf("passed check level = %q, want empty", passed.Level)
	}
}

func TestRenderSARIFDedupesRules(t *testing.T) {
	a, buf := newTestApp()
	res := &in.ServerInfoResult{
		Info: &domain.ServerInfo{URL: "https://example.com"},
		Security: &domain.SecurityReport{
			Checks: []domain.CheckResult{
				{Name: "Same", Passed: false, Severity: domain.SeverityHigh, Detail: "a"},
				{Name: "Same", Passed: false, Severity: domain.SeverityHigh, Detail: "b"},
			},
		},
	}
	if err := a.renderSARIF(res); err != nil {
		t.Fatalf("renderSARIF: %v", err)
	}
	doc := mustDecode(t, buf)
	if got := len(doc.Runs[0].Tool.Driver.Rules); got != 1 {
		t.Errorf("rules = %d, want 1 (deduped)", got)
	}
	if got := len(doc.Runs[0].Results); got != 2 {
		t.Errorf("results = %d, want 2", got)
	}
}

func TestRenderPortsSARIF(t *testing.T) {
	a, buf := newTestApp()
	res := &in.PortScanResult{Results: []domain.PortInfo{
		{Port: 80, Service: "http", Status: "open"},
		{Port: 22, Service: "ssh", Status: "closed"},
		{Port: 443, Service: "https", Status: "open"},
	}}
	if err := a.renderPortsSARIF(res); err != nil {
		t.Fatalf("renderPortsSARIF: %v", err)
	}
	doc := mustDecode(t, buf)
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != 1 || run.Tool.Driver.Rules[0].ID != portRuleID {
		t.Fatalf("rules = %+v, want one %s rule", run.Tool.Driver.Rules, portRuleID)
	}
	if len(run.Results) != 2 {
		t.Fatalf("results = %d, want 2 (open ports only)", len(run.Results))
	}
}

func TestRenderTechStackSARIFEmitsCVE(t *testing.T) {
	a, buf := newTestApp()
	res := &in.TechStackResult{Info: &domain.TechStackInfo{
		URL: "https://example.com",
		Technologies: []domain.Technology{
			{
				Name:    "WordPress",
				Version: "5.0",
				CVEs: []domain.CVE{
					{ID: "CVE-2020-0001", Severity: "Critical", URL: "https://nvd.nist.gov/vuln/detail/CVE-2020-0001"},
					{ID: "CVE-2019-0002", Severity: "Medium", KnownExploited: true, URL: "https://nvd.nist.gov/vuln/detail/CVE-2019-0002"},
				},
			},
		},
	}}
	if err := a.renderTechStackSARIF(res); err != nil {
		t.Fatalf("renderTechStackSARIF: %v", err)
	}
	doc := mustDecode(t, buf)
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(run.Tool.Driver.Rules))
	}
	for _, r := range run.Tool.Driver.Rules {
		if r.HelpURI == "" {
			t.Errorf("rule %s missing helpUri", r.ID)
		}
		if r.Properties.SecuritySeverity == "" {
			t.Errorf("rule %s missing security-severity", r.ID)
		}
	}
	// The known-exploited CVE must be an error even though its severity is medium.
	var kev *sarifResult
	for i := range run.Results {
		if run.Results[i].RuleID == "jin/CVE-2019-0002" {
			kev = &run.Results[i]
		}
	}
	if kev == nil || kev.Level != "error" {
		t.Errorf("known-exploited CVE level = %+v, want error", kev)
	}
}

func TestRenderScanSARIFMergesSources(t *testing.T) {
	a, buf := newTestApp()
	res := &in.FullScanResult{
		Info: &in.ServerInfoResult{Info: &domain.ServerInfo{URL: "https://example.com"}, Security: &domain.SecurityReport{
			Checks: []domain.CheckResult{{Name: "CSP", Passed: false, Severity: domain.SeverityMedium, Detail: "missing"}},
		}},
		Ports: &in.PortScanResult{Results: []domain.PortInfo{{Port: 80, Service: "http", Status: "open"}}},
		TechStack: &in.TechStackResult{Info: &domain.TechStackInfo{
			URL:          "https://example.com",
			Technologies: []domain.Technology{{Name: "nginx", CVEs: []domain.CVE{{ID: "CVE-2021-1234", Severity: "High"}}}},
		}},
		Duration: time.Second,
	}
	if err := a.renderScanSARIF(res); err != nil {
		t.Fatalf("renderScanSARIF: %v", err)
	}
	doc := mustDecode(t, buf)
	run := doc.Runs[0]
	if run.AutomationDetails.ID != "jin/scan" {
		t.Errorf("automationDetails = %+v, want jin/scan", run.AutomationDetails)
	}
	if len(run.Results) != 3 {
		t.Errorf("results = %d, want 3 (1 check + 1 port + 1 cve)", len(run.Results))
	}
}
