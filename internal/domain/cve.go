package domain

// CVE is a single known vulnerability (e.g. from the NVD) tied to a detected
// technology version.
type CVE struct {
	ID string `json:"id"`

	// Severity is the CVSS severity label (None/Low/Medium/High/Critical).
	Severity string `json:"severity,omitempty"`

	// Published is the date the advisory was published (YYYY-MM-DD). CVEs are
	// ordered newest-first so the latest vulnerabilities surface first.
	Published string `json:"published,omitempty"`

	// References lists URLs of public exploit / proof-of-concept resources
	// (Exploit-DB, Metasploit, …) known for this advisory, when any.
	References []string `json:"references,omitempty"`

	// KnownExploited reports whether CISA lists this CVE in its Known
	// Exploited Vulnerabilities (KEV) catalog, i.e. there is confirmed
	// evidence of in-the-wild exploitation.
	KnownExploited bool `json:"known_exploited,omitempty"`

	// KEV carries the CISA catalog details when KnownExploited is true.
	KEV *KEVInfo `json:"kev,omitempty"`

	URL string `json:"url"`
}

// KEVInfo mirrors a CISA Known Exploited Vulnerabilities catalog entry: the
// remediation deadline agencies must meet and the action CISA requires.
type KEVInfo struct {
	DueDate        string `json:"due_date,omitempty"`
	RequiredAction string `json:"required_action,omitempty"`
}

// CVEResult aggregates the CVE findings for one technology name+version
// pair, used by the top-level tech-stack report.
type CVEResult struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	CVEs    []CVE  `json:"cves,omitempty"`
}

// WhoisInfo holds registration data for a domain, retrieved passively via
// RDAP (no WHOIS protocol, no API key).
type WhoisInfo struct {
	Domain      string   `json:"domain"`
	Status      []string `json:"status,omitempty"`
	Nameservers []string `json:"nameservers,omitempty"`
	Registrar   string   `json:"registrar,omitempty"`
	CreatedDate string   `json:"created_date,omitempty"`
	UpdatedDate string   `json:"updated_date,omitempty"`
	ExpiresDate string   `json:"expires_date,omitempty"`
}
