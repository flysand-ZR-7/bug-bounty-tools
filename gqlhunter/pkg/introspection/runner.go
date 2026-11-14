package introspection

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bugbounty-tools/gqlhunter/pkg/client"
	"github.com/bugbounty-tools/gqlhunter/pkg/types"
)

var didYouMeanRegex = regexp.MustCompile(`Did you mean ["']([^"']+)["']`)

// SensitiveKeyword defines patterns for flagging high-value bug bounty fields/operations
type SensitiveKeyword struct {
	Pattern  string
	Category string
	Reason   string
}

var sensitiveKeywords = []SensitiveKeyword{
	{"password", "Auth / Credential", "Password or hash field/operation"},
	{"passwd", "Auth / Credential", "Password field/operation"},
	{"secret", "Auth / Credential", "Secret key or token exposure"},
	{"token", "Auth / Credential", "Authentication/reset token"},
	{"apikey", "Auth / Credential", "API Key exposure or management"},
	{"api_key", "Auth / Credential", "API Key exposure or management"},
	{"jwt", "Auth / Credential", "JWT session token"},
	{"session", "Auth / Credential", "Session identifier"},
	{"otp", "Auth / Credential", "One-Time Password / MFA"},
	{"mfa", "Auth / Credential", "Multi-Factor Authentication"},
	{"totp", "Auth / Credential", "TOTP secret/seed"},
	{"admin", "Privilege / Admin", "Administrative operation or privilege"},
	{"superuser", "Privilege / Admin", "Superuser privilege field"},
	{"role", "Privilege / Admin", "Role/permission assignment (check for IDOR/PrivEsc)"},
	{"permission", "Privilege / Admin", "Permission management"},
	{"impersonat", "Privilege / Admin", "User impersonation capability"},
	{"internal", "Internal / Debug", "Internal-only field or mutation"},
	{"debug", "Internal / Debug", "Debug state or diagnostic data"},
	{"ssn", "PII / Financial", "Social Security Number (PII)"},
	{"creditcard", "PII / Financial", "Credit card / payment info"},
	{"cardnumber", "PII / Financial", "Payment card number"},
	{"cvv", "PII / Financial", "Card verification value"},
	{"iban", "PII / Financial", "Bank account IBAN"},
	{"balance", "PII / Financial", "Account financial balance"},
	{"payout", "PII / Financial", "Payout / withdrawal operation"},
	{"transfer", "PII / Financial", "Funds or ownership transfer"},
	{"delete", "Destructive Action", "Deletion mutation (check authorization)"},
	{"reset", "State Modification", "Account/password reset operation"},
	{"webhook", "SSRF / Integration", "Webhook URL configuration (potential SSRF)"},
	{"callback", "SSRF / Integration", "Callback URL parameter (potential SSRF)"},
	{"upload", "File Handling", "File upload operation"},
	{"export", "Data Exfiltration", "Bulk data export operation"},
	{"dump", "Data Exfiltration", "Database/data dump field"},
}

// RunIntrospection attempts standard introspection, falls back to 8 bypass payloads, and harvests field suggestions if disabled
func RunIntrospection(c *client.GQLClient, endpointURL string, opts *types.Options) (*types.IntrospectionSchema, *types.SchemaSummary, string, []string, string) {
	queryToUse := FullIntrospectionQuery
	if opts != nil && opts.MinimalSchema {
		queryToUse = MinimalIntrospectionQuery
	}

	// 1. Standard POST JSON Introspection
	resp, err := c.PostJSON(endpointURL, queryToUse, nil, nil)
	if err == nil && resp != nil {
		if schema := parseIntrospectionBytes(resp.RawBytes); schema != nil && len(schema.Types) > 0 {
			savedPath := saveSchemaToDisk(endpointURL, resp.RawBytes, opts)
			summary := BuildSchemaSummary(schema)
			return schema, summary, "Standard POST Introspection", nil, savedPath
		}
	}

	// 2. Fallback to Minimal Introspection Query if Full was too deep/rejected
	if opts == nil || !opts.MinimalSchema {
		respMin, errMin := c.PostJSON(endpointURL, MinimalIntrospectionQuery, nil, nil)
		if errMin == nil && respMin != nil {
			if schema := parseIntrospectionBytes(respMin.RawBytes); schema != nil && len(schema.Types) > 0 {
				savedPath := saveSchemaToDisk(endpointURL, respMin.RawBytes, opts)
				summary := BuildSchemaSummary(schema)
				return schema, summary, "Minimal Introspection Query", nil, savedPath
			}
		}
	}

	// 3. Try all 8 Introspection Bypass Techniques (from davidfortytwo/graphql-scanner + WAF regex evasions)
	for _, bp := range IntrospectionBypassPayloads {
		var bpResp *client.ResponseData
		var bpErr error

		switch bp.Transport {
		case "POST_JSON":
			bpResp, bpErr = c.PostJSON(endpointURL, bp.Query, bp.Variables, nil)
		case "GET":
			bpResp, bpErr = c.GetQuery(endpointURL, bp.Query)
		case "POST_RAW":
			bpResp, bpErr = c.PostRawGraphQL(endpointURL, bp.Query)
		case "POST_FORM":
			bpResp, bpErr = c.PostFormURLEncoded(endpointURL, bp.Query)
		}

		if bpErr == nil && bpResp != nil {
			if schema := parseIntrospectionBytes(bpResp.RawBytes); schema != nil && len(schema.Types) > 0 {
				savedPath := saveSchemaToDisk(endpointURL, bpResp.RawBytes, opts)
				summary := BuildSchemaSummary(schema)
				return schema, summary, bp.Name, nil, savedPath
			}
		}
	}

	// 4. If Introspection is completely disabled, harvest field suggestions ("Did you mean...")
	suggestions := harvestFieldSuggestions(c, endpointURL)
	return nil, nil, "", suggestions, ""
}

func parseIntrospectionBytes(raw []byte) *types.IntrospectionSchema {
	var parsed types.IntrospectionResponse
	if err := json.Unmarshal(raw, &parsed); err == nil {
		if parsed.Data != nil && parsed.Data.Schema != nil && len(parsed.Data.Schema.Types) > 0 {
			return parsed.Data.Schema
		}
	}

	// Also support alias-based bypass response: {"data": {"s": {"queryType": ..., "types": [...]}}}
	var generic map[string]interface{}
	if err := json.Unmarshal(raw, &generic); err == nil {
		if dataMap, ok := generic["data"].(map[string]interface{}); ok {
			if sObj, ok := dataMap["s"]; ok {
				sBytes, err := json.Marshal(sObj)
				if err == nil {
					var schema types.IntrospectionSchema
					if json.Unmarshal(sBytes, &schema) == nil && len(schema.Types) > 0 {
						return &schema
					}
				}
			}
		}
	}
	return nil
}

func saveSchemaToDisk(endpointURL string, raw []byte, opts *types.Options) string {
	dir := "schemas"
	if opts != nil && opts.SchemaDumpDir != "" {
		dir = opts.SchemaDumpDir
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return ""
	}

	u, err := url.Parse(endpointURL)
	hostSlug := "target"
	if err == nil && u.Host != "" {
		hostSlug = strings.ReplaceAll(u.Host, ":", "_")
		pathSlug := strings.Trim(strings.ReplaceAll(u.Path, "/", "_"), "_")
		if pathSlug != "" {
			hostSlug = hostSlug + "_" + pathSlug
		}
	}

	outPath := filepath.Join(dir, hostSlug+"-schema.json")
	var prettyObj interface{}
	if json.Unmarshal(raw, &prettyObj) == nil {
		if formatted, err := json.MarshalIndent(prettyObj, "", "  "); err == nil {
			raw = formatted
		}
	}
	if err := os.WriteFile(outPath, raw, 0644); err != nil {
		return ""
	}
	return outPath
}

func harvestFieldSuggestions(c *client.GQLClient, endpointURL string) []string {
	var fields []string
	for i := 0; i < len(CommonProbeWords); i += 8 {
		end := i + 8
		if end > len(CommonProbeWords) {
			end = len(CommonProbeWords)
		}
		batchWords := CommonProbeWords[i:end]
		query := "{ " + strings.Join(batchWords, " ") + " }"
		resp, err := c.PostJSON(endpointURL, query, nil, nil)
		if err != nil || resp == nil {
			continue
		}
		matches := didYouMeanRegex.FindAllStringSubmatch(resp.Body, -1)
		for _, m := range matches {
			if len(m) >= 2 {
				for _, part := range strings.Split(m[1], `" or "`) {
					clean := strings.Trim(part, `"' `)
					if clean != "" {
						fields = append(fields, clean)
					}
				}
			}
		}
	}
	return uniqueStrings(fields)
}

// BuildSchemaSummary transforms a raw IntrospectionSchema into a clean, categorized SchemaSummary
func BuildSchemaSummary(schema *types.IntrospectionSchema) *types.SchemaSummary {
	summary := &types.SchemaSummary{
		QueryTypeName: "Query",
		TotalTypes:    len(schema.Types),
		Directives:    schema.Directives,
	}
	if schema.QueryType != nil && schema.QueryType.Name != "" {
		summary.QueryTypeName = schema.QueryType.Name
	}
	if schema.MutationType != nil && schema.MutationType.Name != "" {
		summary.MutationTypeName = schema.MutationType.Name
	}
	if schema.SubscriptionType != nil && schema.SubscriptionType.Name != "" {
		summary.SubscriptionTypeName = schema.SubscriptionType.Name
	}

	builtInScalars := map[string]bool{
		"String": true, "Int": true, "Float": true, "Boolean": true, "ID": true,
	}

	for _, t := range schema.Types {
		if strings.HasPrefix(t.Name, "__") || builtInScalars[t.Name] {
			continue
		}

		switch t.Name {
		case summary.QueryTypeName:
			for _, f := range t.Fields {
				pf := convertField("Query", f, &summary.SensitiveItems)
				summary.Queries = append(summary.Queries, pf)
				if pf.IsDeprecated {
					summary.DeprecatedFields = append(summary.DeprecatedFields, pf)
				}
			}
		case summary.MutationTypeName:
			for _, f := range t.Fields {
				pf := convertField("Mutation", f, &summary.SensitiveItems)
				summary.Mutations = append(summary.Mutations, pf)
				if pf.IsDeprecated {
					summary.DeprecatedFields = append(summary.DeprecatedFields, pf)
				}
			}
		case summary.SubscriptionTypeName:
			for _, f := range t.Fields {
				pf := convertField("Subscription", f, &summary.SensitiveItems)
				summary.Subscriptions = append(summary.Subscriptions, pf)
				if pf.IsDeprecated {
					summary.DeprecatedFields = append(summary.DeprecatedFields, pf)
				}
			}
		default:
			switch t.Kind {
			case "OBJECT", "INTERFACE":
				var objFields []types.ParsedField
				for _, f := range t.Fields {
					pf := convertField(t.Name, f, &summary.SensitiveItems)
					objFields = append(objFields, pf)
					if pf.IsDeprecated {
						summary.DeprecatedFields = append(summary.DeprecatedFields, pf)
					}
				}
				summary.ObjectTypes = append(summary.ObjectTypes, types.ParsedObject{
					Name:        t.Name,
					Kind:        t.Kind,
					Description: t.Description,
					Fields:      objFields,
				})
			case "INPUT_OBJECT":
				var inFields []types.ParsedField
				for _, inf := range t.InputFields {
					tStr, base := ResolveTypeRef(inf.Type)
					sens, cat, why := checkSensitive(inf.Name)
					if sens {
						summary.SensitiveItems = append(summary.SensitiveItems, types.SensitiveHit{
							Location: fmt.Sprintf("%s.%s (Input)", t.Name, inf.Name),
							Category: cat,
							Reason:   why,
						})
					}
					inFields = append(inFields, types.ParsedField{
						ParentType:      t.Name,
						Name:            inf.Name,
						Description:     inf.Description,
						ReturnType:      tStr,
						BaseType:        base,
						Sensitive:       sens,
						SensitiveReason: why,
					})
				}
				summary.InputTypes = append(summary.InputTypes, types.ParsedObject{
					Name:        t.Name,
					Kind:        t.Kind,
					Description: t.Description,
					Fields:      inFields,
				})
			case "ENUM":
				var vals []string
				for _, ev := range t.EnumValues {
					vals = append(vals, ev.Name)
				}
				summary.EnumTypes = append(summary.EnumTypes, types.ParsedEnum{
					Name:        t.Name,
					Description: t.Description,
					Values:      vals,
				})
			}
		}
	}

	return summary
}

func convertField(parent string, f types.FieldDef, sensList *[]types.SensitiveHit) types.ParsedField {
	retStr, baseType := ResolveTypeRef(f.Type)
	var args []types.ParsedArg
	for _, a := range f.Args {
		aTypeStr, aBase := ResolveTypeRef(a.Type)
		defVal := ""
		if a.DefaultValue != nil {
			defVal = *a.DefaultValue
		}
		args = append(args, types.ParsedArg{
			Name:         a.Name,
			TypeString:   aTypeStr,
			BaseType:     aBase,
			DefaultValue: defVal,
			Required:     strings.HasSuffix(aTypeStr, "!"),
		})
	}

	sens, cat, why := checkSensitive(f.Name)
	if !sens {
		for _, a := range args {
			if sArg, cArg, wArg := checkSensitive(a.Name); sArg {
				sens = true
				cat = cArg
				why = fmt.Sprintf("argument '%s': %s", a.Name, wArg)
				break
			}
		}
	}
	if sens && sensList != nil {
		*sensList = append(*sensList, types.SensitiveHit{
			Location: fmt.Sprintf("%s.%s", parent, f.Name),
			Category: cat,
			Reason:   why,
		})
	}

	return types.ParsedField{
		ParentType:        parent,
		Name:              f.Name,
		Description:       f.Description,
		Args:              args,
		ReturnType:        retStr,
		BaseType:          baseType,
		IsDeprecated:      f.IsDeprecated,
		DeprecationReason: f.DeprecationReason,
		Sensitive:         sens,
		SensitiveReason:   why,
	}
}

// ResolveTypeRef recursively unwraps NON_NULL and LIST wrappers to produce e.g. "[User!]!" and base type "User"
func ResolveTypeRef(tr types.TypeRef) (string, string) {
	switch tr.Kind {
	case "NON_NULL":
		if tr.OfType != nil {
			inner, base := ResolveTypeRef(*tr.OfType)
			return inner + "!", base
		}
		return "!", ""
	case "LIST":
		if tr.OfType != nil {
			inner, base := ResolveTypeRef(*tr.OfType)
			return "[" + inner + "]", base
		}
		return "[]", ""
	default:
		if tr.Name != nil {
			return *tr.Name, *tr.Name
		}
		return "Unknown", "Unknown"
	}
}

func checkSensitive(name string) (bool, string, string) {
	lower := strings.ToLower(name)
	for _, kw := range sensitiveKeywords {
		if strings.Contains(lower, kw.Pattern) {
			return true, kw.Category, kw.Reason
		}
	}
	return false, "", ""
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
