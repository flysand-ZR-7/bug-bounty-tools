package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bugbounty-tools/gqlhunter/pkg/types"
)

// SaveJSONReport exports all discovered endpoints, schemas, findings, and generated queries to a JSON file
func SaveJSONReport(path string, reports []types.EndpointReport) error {
	wrapper := map[string]interface{}{
		"tool":            "GQLHunter v2.0 (GraphQL Endpoint Finder, Introspection Viewer & Security Scanner)",
		"generated_at":    time.Now().UTC().Format(time.RFC3339),
		"total_endpoints": len(reports),
		"endpoints":       reports,
	}
	data, err := json.MarshalIndent(wrapper, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// SaveMarkdownReport exports a clean Bug Bounty Markdown report with tables, schema breakdowns, and curl PoCs
func SaveMarkdownReport(path string, reports []types.EndpointReport) error {
	var sb strings.Builder
	sb.WriteString("# GQLHunter — GraphQL Recon, Introspection & Security Report\n\n")
	sb.WriteString(fmt.Sprintf("- **Generated At:** `%s`\n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("- **Confirmed GraphQL Endpoints:** `%d`\n\n", len(reports)))

	sb.WriteString("## 1. Discovered GraphQL Endpoints\n\n")
	sb.WriteString("| # | Endpoint URL | HTTP Status | Latency | Engine Fingerprint | IDE Exposed | Discovery Source |\n")
	sb.WriteString("|---|---|---|---|---|---|---|\n")
	for i, r := range reports {
		ep := r.Endpoint
		ide := ep.IDEType
		if ide == "" {
			ide = "None"
		}
		sb.WriteString(fmt.Sprintf("| %d | `%s` | %d | %dms | %s | %s | `%s` |\n",
			i+1, ep.EndpointURL, ep.StatusCode, ep.LatencyMs, ep.EngineHint, ide, ep.DiscoveredFrom))
	}
	sb.WriteString("\n---\n\n")

	for i, r := range reports {
		sb.WriteString(fmt.Sprintf("## 2.%d Target Endpoint: `%s`\n\n", i+1, r.Endpoint.EndpointURL))
		sb.WriteString(fmt.Sprintf("- **Allowed Methods:** `%s`\n", strings.Join(r.Endpoint.AllowedMethods, ", ")))
		sb.WriteString(fmt.Sprintf("- **Introspection Enabled:** `%v`\n", r.IntrospectionActive))
		if r.BypassMethodUsed != "" {
			sb.WriteString(fmt.Sprintf("- **Retrieval / Bypass Method:** `%s`\n", r.BypassMethodUsed))
		}
		if r.SchemaFileSaved != "" {
			sb.WriteString(fmt.Sprintf("- **Saved Schema File:** `%s`\n", r.SchemaFileSaved))
		}
		sb.WriteString("\n")

		// Security Findings
		if len(r.Findings) > 0 {
			sb.WriteString("### Security & Misconfiguration Findings\n\n")
			sb.WriteString("| ID | Severity | Finding | Status | Latency |\n")
			sb.WriteString("|---|---|---|---|---|\n")
			for _, f := range r.Findings {
				sb.WriteString(fmt.Sprintf("| `%s` | **%s** | %s | %d | %.2fs |\n",
					f.ID, f.Severity, strings.ReplaceAll(f.Name, "|", "\\|"), f.Status, f.LatencySec))
			}
			sb.WriteString("\n")

			for _, f := range r.Findings {
				if f.Severity == "INFO" {
					continue
				}
				sb.WriteString(fmt.Sprintf("#### [%s] %s (`%s`)\n\n", f.Severity, f.Name, f.ID))
				sb.WriteString(fmt.Sprintf("- **Description:** %s\n", f.Description))
				sb.WriteString(fmt.Sprintf("- **Remediation:** %s\n", f.Remediation))
				if f.Fragment != "" {
					sb.WriteString(fmt.Sprintf("- **Evidence Fragment:** `%s`\n", strings.ReplaceAll(f.Fragment, "\n", " ")))
				}
				if f.RedactedCurl != "" {
					sb.WriteString("\n```bash\n" + f.RedactedCurl + "\n```\n\n")
				}
			}
		}

		// Schema Summary
		if r.SchemaSummary != nil {
			sum := r.SchemaSummary
			sb.WriteString("### Introspection Schema Summary\n\n")
			sb.WriteString(fmt.Sprintf("- **Queries:** `%d` | **Mutations:** `%d` | **Subscriptions:** `%d` | **Object Types:** `%d` | **Sensitive Hits:** `%d`\n\n",
				len(sum.Queries), len(sum.Mutations), len(sum.Subscriptions), len(sum.ObjectTypes), len(sum.SensitiveItems)))

			if len(sum.SensitiveItems) > 0 {
				sb.WriteString("#### High-Value Sensitive Fields & Operations\n\n")
				sb.WriteString("| Location | Category | Reason |\n|---|---|---|\n")
				for _, hit := range sum.SensitiveItems {
					sb.WriteString(fmt.Sprintf("| `%s` | %s | %s |\n", hit.Location, hit.Category, hit.Reason))
				}
				sb.WriteString("\n")
			}
		}

		// Auto-generated Operations
		if len(r.GeneratedOps) > 0 {
			sb.WriteString("### Auto-Generated Queries & Mutations (Sample PoCs)\n\n")
			limit := len(r.GeneratedOps)
			if limit > 25 {
				limit = 25
			}
			for j := 0; j < limit; j++ {
				op := r.GeneratedOps[j]
				sb.WriteString(fmt.Sprintf("#### %s: `%s` → `%s`\n\n", op.OperationType, op.Name, op.ReturnType))
				sb.WriteString("```graphql\n" + op.QueryString + "\n```\n\n")
				sb.WriteString("```bash\n" + op.CurlCommand + "\n```\n\n")
			}
		}
		sb.WriteString("---\n\n")
	}

	return os.WriteFile(path, []byte(sb.String()), 0644)
}
