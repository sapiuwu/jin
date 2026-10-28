package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aliftech/jin/internal/domain"
	"github.com/aliftech/jin/internal/port/out"
	appversion "github.com/aliftech/jin/internal/version"
)

const (
	nvdBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	// cisaKEVURL is the CISA Known Exploited Vulnerabilities (KEV) catalog
	// feed, used to flag which detected CVEs are confirmed exploited in the
	// wild rather than merely known. It is authoritative and freely
	// downloadable, so it is fetched once per run and cached like NVD data.
	cisaKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// kevCacheKey is the cache key under which the KEV catalog is stored in
	// the shared NVD cache (distinct from the cpe:* product keys).
	kevCacheKey = "kev:catalog"
	// nvdRateWindow is the fixed window NVD enforces its request budget on.
	nvdRateWindow = 30 * time.Second
	// nvdMaxRetries is how many additional attempts are made after a 403/429.
	nvdMaxRetries = 2
	// nvdMaxRate caps a configured requests-per-window override so a typo
	// cannot produce a microsecond ticker.
	nvdMaxRate = 10000
)

// NVDChecker is an out.CVEChecker adapter that queries the NIST National
// Vulnerability Database (NVD) 2.0 REST API for a given technology. It
// paces itself through a token-bucket rate limiter (5 req/30s unauthenticated,
// 50 with an API key), retries throttled responses with exponential backoff
// while honoring Retry-After, and memoizes answers in a two-layer cache so
// repeated technology+version pairs hit NVD at most once per TTL. When NVD
// throttles for good, Check returns an error wrapping out.ErrRateLimited.
type NVDChecker struct {
	client     *http.Client
	endpoint   string // overridable for tests
	apiKey     string
	ratePer30s int // 0 = automatic (5 without key, 50 with)
	limiter    *rateLimiter
	cache      *Cache // optional; nil disables caching
	backoff    time.Duration

	// kevEndoint is the CISA KEV catalog URL, overridable for tests.
	kevEndpoint string
	// kevMu guards the lazily-loaded, memoized KEV catalog so NVD checks
	// that run concurrently only fetch it once.
	kevMu     sync.Mutex
	kevLoaded bool
	kevCat    map[string]domain.KEVInfo
}

// NVDOption configures optional behaviour of the adapter.
type NVDOption func(*NVDChecker)

// WithNVDAPIKey sends the NVD API key in the required `apiKey` header
// (never as a query parameter) and raises the rate budget to 50 req/30s.
func WithNVDAPIKey(key string) NVDOption {
	return func(c *NVDChecker) { c.apiKey = strings.TrimSpace(key) }
}

// WithNVDRateLimit overrides the requests-per-30s budget (0 = automatic:
// 5 unauthenticated, 50 with an API key).
func WithNVDRateLimit(perWindow int) NVDOption {
	return func(c *NVDChecker) { c.ratePer30s = perWindow }
}

// WithNVDCache attaches the two-layer result cache. A nil cache disables
// caching entirely.
func WithNVDCache(cache *Cache) NVDOption {
	return func(c *NVDChecker) { c.cache = cache }
}

// NewNVDChecker builds the adapter, routed through an optional upstream
// proxy ("" for a direct connection).
func NewNVDChecker(timeout time.Duration, proxy string, opts ...NVDOption) out.CVEChecker {
	c := &NVDChecker{
		client:      newHTTPClient(timeout, proxy),
		endpoint:    nvdBaseURL,
		kevEndpoint: cisaKEVURL,
		backoff:     time.Second,
	}
	for _, opt := range opts {
		opt(c)
	}
	c.limiter = newNVDRateLimiter(c.apiKey, c.ratePer30s)
	return c
}

// newNVDRateLimiter maps the effective requests-per-window budget onto a
// token bucket: burst equals the window budget (NVD grants the window up
// front) and one token is replenished every window/budget.
func newNVDRateLimiter(apiKey string, ratePer30s int) *rateLimiter {
	perWindow := nvdRatePerWindow(apiKey, ratePer30s)
	return newRateLimiter(nvdRateWindow/time.Duration(perWindow), perWindow)
}

// nvdRatePerWindow resolves how many NVD requests are allowed per 30s
// window: an explicit override wins, otherwise an API key grants the
// authenticated budget of 50, and the public budget is 5.
func nvdRatePerWindow(apiKey string, override int) int {
	switch {
	case override > nvdMaxRate:
		return nvdMaxRate
	case override > 0:
		return override
	case apiKey != "":
		return 50
	default:
		return 5
	}
}

// cpeTriplet maps a detected technology name to its NVD CPE
// vendor:product pair. Only populated entries are checked.
var cpeTriplet = map[string][2]string{
	"WordPress":        {"wordpress", "wordpress"},
	"Drupal":           {"drupal", "drupal"},
	"Joomla":           {"joomla", "joomla"},
	"Magento":          {"magento", "magento"},
	"Shopify":          {"shopify", "shopify"},
	"Wix":              {"wix", "wix"},
	"Nginx":            {"nginx", "nginx"},
	"Apache":           {"apache", "http_server"},
	"Microsoft IIS":    {"microsoft", "internet_information_server"},
	"LiteSpeed":        {"litespeed", "litespeed"},
	"PHP":              {"php", "php"},
	"ASP.NET":          {"microsoft", "asp.net"},
	"Express":          {"openjsf", "express"},
	"Laravel":          {"laravel", "laravel"},
	"Django":           {"djangoproject", "django"},
	"Ruby on Rails":    {"rubyonrails", "ruby_on_rails"},
	"jQuery":           {"jquery", "jquery"},
	"Bootstrap":        {"twbs", "bootstrap"},
	"React":            {"facebook", "react"},
	"Vue.js":           {"vuejs", "vue"},
	"Angular":          {"angular", "angular"},
	"Tailwind CSS":     {"tailwindlabs", "tailwindcss"},
	"Tomcat":           {"apache", "tomcat"},
	"Jetty":            {"eclipse", "jetty"},
	"Kestrel":          {"microsoft", "asp.net_core"},
	"Google reCAPTCHA": {"google", "recaptcha"},
	"Google Analytics": {"google", "analytics"},
}

type cveMetrics struct {
	V31 []struct {
		CVSSData     struct{ BaseScore float64 } `json:"cvssData"`
		BaseSeverity string                      `json:"baseSeverity"`
	} `json:"cvssMetricV31"`
	V30 []struct {
		CVSSData     struct{ BaseScore float64 } `json:"cvssData"`
		BaseSeverity string                      `json:"baseSeverity"`
	} `json:"cvssMetricV30"`
	V2 []struct {
		CVSSData     struct{ BaseScore float64 } `json:"cvssData"`
		BaseSeverity string                      `json:"baseSeverity"`
	} `json:"cvssMetricV2"`
}

// nvdReference is a single advisory reference entry in an NVD response.
type nvdReference struct {
	URL string `json:"url"`
}

type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID         string         `json:"id"`
			Published  string         `json:"published"`
			Metrics    cveMetrics     `json:"metrics"`
			References []nvdReference `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// Check implements out.CVEChecker. Answers are served from the cache when
// fresh; otherwise the request is paced through the rate limiter before
// hitting NVD. Results are sorted newest-first and enriched against the CISA
// Known Exploited Vulnerabilities catalog.
func (c *NVDChecker) Check(ctx context.Context, name, version string) ([]domain.CVE, error) {
	triplet, ok := cpeTriplet[name]
	if !ok || version == "" {
		return nil, nil
	}
	version = strings.TrimSpace(version)

	// cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*
	cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*",
		strings.ToLower(triplet[0]),
		strings.ToLower(triplet[1]),
		url.QueryEscape(version))

	if c.cache != nil {
		if raw, found := c.cache.Get(cpe); found {
			var cached []domain.CVE
			if err := json.Unmarshal(raw, &cached); err == nil {
				c.enrichWithKEV(ctx, cached)
				return cached, nil
			}
		}
	}

	if err := c.limiter.Wait(ctx); err != nil {
		return nil, err
	}

	cves, err := c.fetch(ctx, cpe)
	if err != nil {
		return nil, err
	}

	c.enrichWithKEV(ctx, cves)

	if c.cache != nil {
		if raw, err := json.Marshal(cves); err == nil {
			c.cache.Set(cpe, raw)
		}
	}
	return cves, nil
}

// enrichWithKEV marks every CVE that appears in the CISA Known Exploited
// Vulnerabilities catalog, attaching the catalog's remediation deadline and
// required action. It is idempotent, so cached results can be re-enriched
// safely, and never fails the lookup: enrichment is best-effort metadata.
func (c *NVDChecker) enrichWithKEV(ctx context.Context, cves []domain.CVE) {
	catalog := c.kevCatalog(ctx)
	if len(catalog) == 0 {
		return
	}
	for i := range cves {
		kev, ok := catalog[cves[i].ID]
		if !ok {
			continue
		}
		cves[i].KnownExploited = true
		v := kev
		cves[i].KEV = &v
	}
}

// kevCatalog lazily loads the CISA Known Exploited Vulnerabilities catalog
// exactly once per run, reusing the shared NVD cache so later runs skip the
// network entirely. A load failure is non-fatal: results simply go
// unannotated (an empty catalog), and the empty map is memoized so we don't
// hammer a flaky feed on every concurrent CVE check.
func (c *NVDChecker) kevCatalog(ctx context.Context) map[string]domain.KEVInfo {
	c.kevMu.Lock()
	defer c.kevMu.Unlock()
	if c.kevLoaded {
		return c.kevCat
	}
	c.kevLoaded = true
	c.kevCat = map[string]domain.KEVInfo{}

	if c.cache != nil {
		if raw, ok := c.cache.Get(kevCacheKey); ok {
			var cat map[string]domain.KEVInfo
			if err := json.Unmarshal(raw, &cat); err == nil {
				c.kevCat = cat
				return c.kevCat
			}
		}
	}

	body, err := c.fetchKEV(ctx)
	if err != nil {
		return c.kevCat
	}
	cat, err := decodeKEVCatalog(body)
	if err != nil {
		return c.kevCat
	}
	c.kevCat = cat
	if c.cache != nil {
		if raw, err := json.Marshal(cat); err == nil {
			c.cache.Set(kevCacheKey, raw)
		}
	}
	return c.kevCat
}

// fetchKEV retrieves the CISA KEV catalog feed body.
func (c *NVDChecker) fetchKEV(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.kevEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "jin-cve-checker/"+appversion.Version)
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cisa kev returned status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// kevResponse is the top-level shape of the CISA KEV catalog JSON feed.
type kevResponse struct {
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID          string `json:"cveID"`
	DueDate        string `json:"dueDate"`
	RequiredAction string `json:"requiredAction"`
}

// decodeKEVCatalog flattens the CISA KEV feed into a CVE-ID → details map.
func decodeKEVCatalog(body []byte) (map[string]domain.KEVInfo, error) {
	var r kevResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	cat := make(map[string]domain.KEVInfo, len(r.Vulnerabilities))
	for _, e := range r.Vulnerabilities {
		if e.CVEID == "" {
			continue
		}
		cat[e.CVEID] = domain.KEVInfo{DueDate: e.DueDate, RequiredAction: e.RequiredAction}
	}
	return cat, nil
}

// fetch performs the actual NVD query, retrying throttling responses
// (403/429 — NVD signals abuse detection with 403) up to nvdMaxRetries
// times with exponential backoff, preferring the server's Retry-After
// hint. When the retries are exhausted (or the hint does not fit into the
// remaining scan budget) the error wraps out.ErrRateLimited so callers can
// distinguish "throttled" from "no CVEs". Other status codes and transport
// failures are returned as-is without retrying.
func (c *NVDChecker) fetch(ctx context.Context, cpe string) ([]domain.CVE, error) {
	apiURL := c.endpoint + "?resultsPerPage=20&cpeName=" + cpe

	var wait time.Duration
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				// We were still throttled when the budget ran out: report
				// the throttling, not the deadline.
				return nil, fmt.Errorf("%w: interrupted while backing off: %v", out.ErrRateLimited, ctx.Err())
			case <-time.After(wait):
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "jin-cve-checker/"+appversion.Version)
		if c.apiKey != "" {
			req.Header.Set("apiKey", c.apiKey)
		}

		resp, err := c.client.Do(req)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode == http.StatusOK {
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return nil, err
			}
			return decodeNVDCVEs(body)
		}
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
		resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
			return nil, fmt.Errorf("nvd returned status %d", resp.StatusCode)
		}
		if attempt >= nvdMaxRetries {
			return nil, fmt.Errorf("%w: nvd returned status %d after %d attempts",
				out.ErrRateLimited, resp.StatusCode, attempt+1)
		}

		// Exponential backoff (base, 2×base, …) escalated to whatever the
		// server asked for, but never beyond the remaining budget — waiting
		// for a retry that cannot happen would only hide the throttle.
		wait = c.backoff << attempt
		if retryAfter > wait {
			wait = retryAfter
		}
		if deadline, ok := ctx.Deadline(); ok && time.Now().Add(wait).After(deadline) {
			return nil, fmt.Errorf("%w: nvd returned status %d (retry-after %s exceeds the scan budget)",
				out.ErrRateLimited, resp.StatusCode, wait)
		}
	}
}

// decodeNVDCVEs converts an NVD 2.0 response body into domain.CVE values,
// trimmed to publish date only and ordered from newest to oldest.
func decodeNVDCVEs(body []byte) ([]domain.CVE, error) {
	var r nvdResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	cves := make([]domain.CVE, 0, len(r.Vulnerabilities))
	for _, v := range r.Vulnerabilities {
		cves = append(cves, domain.CVE{
			ID:         v.CVE.ID,
			Severity:   nvdSeverity(v.CVE.Metrics),
			Published:  formatPublished(v.CVE.Published),
			References: exploitReferences(v.CVE.References),
			URL:        "https://nvd.nist.gov/vuln/detail/" + v.CVE.ID,
		})
	}
	sortCvesByNewest(cves)
	return cves, nil
}

// sortCvesByNewest orders CVEs most-recently-published first. NVD publishes
// timestamps in a single ISO-8601 format, so plain string comparison equals
// chronological ordering; missing dates sort last.
func sortCvesByNewest(cves []domain.CVE) {
	sort.SliceStable(cves, func(i, j int) bool {
		return cves[i].Published > cves[j].Published
	})
}

// formatPublished trims an NVD published timestamp (e.g. 2024-06-01T12:00:00.000)
// down to a date so reports stay compact. Unparseable values are clipped
// defensively instead of failing the whole lookup.
func formatPublished(ts string) string {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return ""
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000", "2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, ts); err == nil {
			return t.Format("2006-01-02")
		}
	}
	return ts[:min(len(ts), 10)]
}

// maxExploitRefs caps how many public exploit references are reported per
// CVE so a single advisory cannot drown the human report.
const maxExploitRefs = 3

// exploitReferences keeps only NVD references that point at public exploit
// or proof-of-concept resources, so the report answers "is there a public
// exploit for this?" without flooding the user with every vendor advisory.
func exploitReferences(refs []nvdReference) []string {
	var out []string
	for _, r := range refs {
		u := strings.TrimSpace(r.URL)
		if u == "" || !exploitHost(u) {
			continue
		}
		out = append(out, u)
		if len(out) == maxExploitRefs {
			break
		}
	}
	return out
}

// exploitHost reports whether u is served by a well-known public exploit /
// proof-of-concept repository.
func exploitHost(u string) bool {
	for _, h := range []string{
		"exploit-db.com",
		"metasploit.com",
		"packetstormsecurity.com",
		"raw.githubusercontent.com",
	} {
		if strings.Contains(u, h) {
			return true
		}
	}
	return false
}

// parseRetryAfter interprets a Retry-After header, which is either a delay
// in seconds or an HTTP date. Unparseable or past values yield 0.
func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func nvdSeverity(m cveMetrics) string {
	for _, x := range m.V31 {
		if x.BaseSeverity != "" {
			return x.BaseSeverity
		}
	}
	for _, x := range m.V30 {
		if x.BaseSeverity != "" {
			return x.BaseSeverity
		}
	}
	for _, x := range m.V2 {
		if x.BaseSeverity != "" {
			return x.BaseSeverity
		}
	}
	return ""
}
