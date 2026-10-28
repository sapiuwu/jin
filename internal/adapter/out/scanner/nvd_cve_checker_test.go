package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aliftech/jin/internal/domain"
	"github.com/aliftech/jin/internal/port/out"
)

const nvdTestBody = `{"vulnerabilities":[{"cve":{"id":"CVE-2024-1234","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8},"baseSeverity":"CRITICAL"}]}}}]}`

// newTestNVDChecker builds a checker pointed at srv with test-friendly
// retry pacing (1ms backoff instead of the production 1s).
func newTestNVDChecker(t *testing.T, srv *httptest.Server, opts ...NVDOption) *NVDChecker {
	t.Helper()
	opts = append(opts, func(c *NVDChecker) {
		c.endpoint = srv.URL
		c.backoff = time.Millisecond
	})
	return NewNVDChecker(time.Second, "", opts...).(*NVDChecker)
}

func TestNVDCheckerSendsAPIKeyHeaderAndParsesCVEs(t *testing.T) {
	keyCh := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyCh <- r.Header.Get("apiKey")
		fmt.Fprint(w, nvdTestBody)
	}))
	defer srv.Close()

	c := newTestNVDChecker(t, srv, WithNVDAPIKey("secret-key"))
	cves, err := c.Check(context.Background(), "Nginx", "1.2.3")
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if got := <-keyCh; got != "secret-key" {
		t.Errorf("apiKey header = %q, want %q", got, "secret-key")
	}
	if len(cves) != 1 {
		t.Fatalf("Check() returned %d CVEs, want 1", len(cves))
	}
	if cves[0].ID != "CVE-2024-1234" || cves[0].Severity != "CRITICAL" {
		t.Errorf("Check() = %+v, want CVE-2024-1234/CRITICAL", cves[0])
	}
	wantURL := "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"
	if cves[0].URL != wantURL {
		t.Errorf("CVE URL = %q, want %q", cves[0].URL, wantURL)
	}
}

func TestNVDCheckerRetriesThrottledRequestThenSucceeds(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, nvdTestBody)
	}))
	defer srv.Close()

	c := newTestNVDChecker(t, srv)
	cves, err := c.Check(context.Background(), "Nginx", "1.2.3")
	if err != nil {
		t.Fatalf("Check() error = %v, want success after retry", err)
	}
	if len(cves) != 1 {
		t.Errorf("Check() returned %d CVEs, want 1", len(cves))
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("server saw %d requests, want 2 (initial + 1 retry)", n)
	}
}

func TestNVDCheckerReportsRateLimitAfterRetriesExhausted(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	c := newTestNVDChecker(t, srv)
	_, err := c.Check(context.Background(), "Nginx", "1.2.3")
	if err == nil {
		t.Fatal("Check() error = nil, want a rate-limit error")
	}
	if !errors.Is(err, out.ErrRateLimited) {
		t.Errorf("Check() error = %v, want it to wrap out.ErrRateLimited", err)
	}
	if n := calls.Load(); n != 3 {
		t.Errorf("server saw %d requests, want 3 (1 + max 2 retries)", n)
	}
}

func TestNVDCheckerDoesNotRetryServerErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := newTestNVDChecker(t, srv)
	_, err := c.Check(context.Background(), "Nginx", "1.2.3")
	if err == nil {
		t.Fatal("Check() error = nil, want an error")
	}
	if errors.Is(err, out.ErrRateLimited) {
		t.Errorf("Check() error = %v, a plain 500 must not be reported as rate limiting", err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("server saw %d requests, want 1 (500 is not retried)", n)
	}
}

func TestNVDCheckerHonorsRetryAfterHeader(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, nvdTestBody)
	}))
	defer srv.Close()

	c := newTestNVDChecker(t, srv)
	c.backoff = 0 // only the server's hint may cause a delay

	start := time.Now()
	if _, err := c.Check(context.Background(), "Nginx", "1.2.3"); err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Errorf("Check() returned after %v, want it to wait for Retry-After (1s)", elapsed)
	}
}

func TestNVDCheckerFailsFastWhenRetryAfterExceedsBudget(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	c := newTestNVDChecker(t, srv)
	start := time.Now()
	_, err := c.Check(ctx, "Nginx", "1.2.3")
	if !errors.Is(err, out.ErrRateLimited) {
		t.Fatalf("Check() error = %v, want it to wrap out.ErrRateLimited", err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Errorf("Check() took %v, want an immediate failure instead of sleeping 30s", elapsed)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("server saw %d requests, want 1", n)
	}
}

func TestNVDCheckerCachesWithinARun(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, nvdTestBody)
	}))
	defer srv.Close()

	c := newTestNVDChecker(t, srv, WithNVDCache(NewCache("", "nvd", time.Hour)))
	for i := 0; i < 3; i++ {
		if _, err := c.Check(context.Background(), "Nginx", "1.2.3"); err != nil {
			t.Fatalf("Check() #%d error = %v", i+1, err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("server saw %d requests for 3 identical checks, want 1", n)
	}
}

func TestNVDCheckerCachesAcrossRunsOnDisk(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, nvdTestBody)
	}))
	defer srv.Close()

	dir := t.TempDir()

	first := newTestNVDChecker(t, srv, WithNVDCache(NewCache(dir, "nvd", time.Hour)))
	if _, err := first.Check(context.Background(), "Nginx", "1.2.3"); err != nil {
		t.Fatalf("first Check() error = %v", err)
	}

	// A fresh checker with a fresh cache instance simulates a later run
	// reading the persisted store.
	second := newTestNVDChecker(t, srv, WithNVDCache(NewCache(dir, "nvd", time.Hour)))
	cves, err := second.Check(context.Background(), "Nginx", "1.2.3")
	if err != nil {
		t.Fatalf("second Check() error = %v", err)
	}
	if len(cves) != 1 {
		t.Errorf("cached Check() returned %d CVEs, want 1", len(cves))
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("server saw %d requests across two runs, want 1", n)
	}
}

func TestNVDCheckerSkipsUnmappedTechnologies(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, nvdTestBody)
	}))
	defer srv.Close()

	c := newTestNVDChecker(t, srv)
	tests := []struct {
		name    string
		tech    string
		version string
	}{
		{"no CPE mapping", "SomeUnknownTool", "1.0"},
		{"no version", "Nginx", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cves, err := c.Check(context.Background(), tt.tech, tt.version)
			if err != nil || cves != nil {
				t.Errorf("Check(%q, %q) = (%v, %v), want (nil, nil)", tt.tech, tt.version, cves, err)
			}
		})
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("server saw %d requests, want 0 for unmapped lookups", n)
	}
}

func TestDecodeNVDCVEsSortsNewestFirstAndCollectsExploitRefs(t *testing.T) {
	body := `{
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2024-0002",
        "published": "2024-03-01T09:00:00.000",
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 6.1}, "baseSeverity": "MEDIUM"}]},
        "references": [
          {"source": "vendor", "url": "https://example.com/advisory"},
          {"source": "EXPLOIT-DB", "url": "https://www.exploit-db.com/exploits/51234"}
        ]
      }
    },
    {
      "cve": {
        "id": "CVE-2024-0003",
        "published": "2024-06-15T12:00:00.000",
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}, "baseSeverity": "CRITICAL"}]}
      }
    }
  ]
}`
	cves, err := decodeNVDCVEs([]byte(body))
	if err != nil {
		t.Fatalf("decodeNVDCVEs() error = %v", err)
	}
	if len(cves) != 2 {
		t.Fatalf("decodeNVDCVEs() returned %d CVEs, want 2", len(cves))
	}
	// Newest published date must sort first.
	if cves[0].ID != "CVE-2024-0003" || cves[1].ID != "CVE-2024-0002" {
		t.Errorf("order = [%s, %s], want [CVE-2024-0003, CVE-2024-0002] (newest first)",
			cves[0].ID, cves[1].ID)
	}
	if got := cves[0].Published; got != "2024-06-15" {
		t.Errorf("Published = %q, want 2024-06-15 (trimmed to date)", got)
	}
	if got := cves[0].Severity; got != "CRITICAL" {
		t.Errorf("Severity = %q, want CRITICAL", got)
	}
	// Only exploit-bearing references survive the filter.
	refs := cves[1].References
	if len(refs) != 1 || refs[0] != "https://www.exploit-db.com/exploits/51234" {
		t.Errorf("References = %v, want only the exploit-db link", refs)
	}
	if cves[0].References != nil {
		t.Errorf("References = %v, want nil when no exploit links exist", cves[0].References)
	}
}

const kevTestBody = `{
  "vulnerabilities": [
    {"cveID": "CVE-2024-1234", "dueDate": "2024-07-15", "requiredAction": "Apply vendor mitigations."},
    {"cveID": "CVE-2024-9999", "dueDate": "2024-08-01", "requiredAction": "Update the component."}
  ]
}`

// kevTestBodyForNCVEs returns an NVD response with n distinct CVEs, all tied
// to the same CPE query while avoiding per-run cache collisions.
func kevTestBodyForNCVEs(ids ...string) string {
	vulns := ""
	for _, id := range ids {
		vulns += fmt.Sprintf(`{"cve":{"id":%q,"published":"2024-01-01T00:00:00.000"}},`, id)
	}
	return `{"vulnerabilities":[` + vulns[:len(vulns)-1] + `]}`
}

// newKEVTestNVDChecker wires an httptest server that serves both the NVD CPE
// query and the CISA KEV catalog, so Check exercises both endpoints.
func newKEVTestNVDChecker(t *testing.T, nvdBody, kevBody string, kevStatus int, opts ...NVDOption) (*NVDChecker, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/kev":
			if kevStatus != http.StatusOK {
				w.WriteHeader(kevStatus)
				return
			}
			fmt.Fprint(w, kevBody)
		case r.URL.Query().Get("cpeName") != "":
			fmt.Fprint(w, nvdBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c := newTestNVDChecker(t, srv, opts...)
	c.kevEndpoint = srv.URL + "/kev"
	return c, srv
}

func TestNVDCheckerMarksKnownExploitedCVEsFromCisaKEV(t *testing.T) {
	nvdBody := kevTestBodyForNCVEs("CVE-2024-1234", "CVE-2024-9999", "CVE-2024-5678")
	c, _ := newKEVTestNVDChecker(t, nvdBody, kevTestBody, http.StatusOK)

	cves, err := c.Check(context.Background(), "Nginx", "1.2.3")
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if len(cves) != 3 {
		t.Fatalf("Check() returned %d CVEs, want 3", len(cves))
	}

	byID := map[string]domain.CVE{}
	for _, cve := range cves {
		byID[cve.ID] = cve
	}

	for _, id := range []string{"CVE-2024-1234", "CVE-2024-9999"} {
		got := byID[id]
		if !got.KnownExploited {
			t.Errorf("%s KnownExploited = false, want true (listed in CISA KEV)", id)
		}
		if got.KEV == nil {
			t.Fatalf("%s KEV = nil, want catalog details", id)
		}
		if got.KEV.DueDate == "" || got.KEV.RequiredAction == "" {
			t.Errorf("%s KEV = %+v, want due date and required action", id, got.KEV)
		}
	}

	if got := byID["CVE-2024-5678"]; got.KnownExploited || got.KEV != nil {
		t.Errorf("CVE-2024-5678 = %+v, want no KEV annotation for a non-listed CVE", got)
	}
}

func TestNVDCheckerSucceedsWhenKEVFeedIsDown(t *testing.T) {
	nvdBody := kevTestBodyForNCVEs("CVE-2024-1234")
	c, _ := newKEVTestNVDChecker(t, nvdBody, kevTestBody, http.StatusInternalServerError)

	cves, err := c.Check(context.Background(), "Nginx", "1.2.3")
	if err != nil {
		t.Fatalf("Check() error = %v, want NVD results even without the KEV feed", err)
	}
	if len(cves) != 1 {
		t.Fatalf("Check() returned %d CVEs, want 1", len(cves))
	}
	if cves[0].KnownExploited {
		t.Error("KnownExploited = true, want false when the KEV feed is unavailable")
	}
}

func TestNVDCheckerFetchesKEVCatalogOnlyOncePerRun(t *testing.T) {
	var kevCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/kev":
			kevCalls.Add(1)
			fmt.Fprint(w, kevTestBody)
		case r.URL.Query().Get("cpeName") != "":
			fmt.Fprint(w, kevTestBodyForNCVEs("CVE-2024-1234"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newTestNVDChecker(t, srv, WithNVDCache(NewCache("", "nvd", time.Hour)))
	c.kevEndpoint = srv.URL + "/kev"

	// Two distinct CPE lookups in the same run must trigger a single KEV fetch.
	if _, err := c.Check(context.Background(), "Nginx", "1.2.3"); err != nil {
		t.Fatalf("Check(Nginx) error = %v", err)
	}
	if _, err := c.Check(context.Background(), "Apache", "2.4.1"); err != nil {
		t.Fatalf("Check(Apache) error = %v", err)
	}
	if n := kevCalls.Load(); n != 1 {
		t.Errorf("KEV feed fetched %d times, want 1", n)
	}
}
