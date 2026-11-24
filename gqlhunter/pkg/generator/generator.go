package generator

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/bugbounty-tools/gqlhunter/pkg/client"
	"github.com/bugbounty-tools/gqlhunter/pkg/types"
)

// GenerateSampleOperations builds ready-to-execute Queries & Mutations with curl and Burp Suite templates
func GenerateSampleOperations(c *client.GQLClient, endpointURL string, summary *types.SchemaSummary, suggestedFields []string) []types.GeneratedOperation {
	var ops []types.GeneratedOperation

	// If introspection was blocked but we harvested suggested fields, generate probes for those!
	if summary == nil {
		for _, sf := range suggestedFields {
			qStr := fmt.Sprintf("query {\n  %s\n}", sf)
			bodyJSON, _ := json.Marshal(map[string]interface{}{"query": qStr})
			ops = append(ops, types.GeneratedOperation{
				OperationType: "Query (Suggested Field)",
				Name:          sf,
				ReturnType:    "Unknown",
				QueryString:   qStr,
				CurlCommand:   c.FormatCurl(endpointURL, "POST", "application/json", string(bodyJSON)),
				BurpRequest:   buildBurpHTTP(c, endpointURL, string(bodyJSON)),
			})
		}
		return ops
	}

	// Build lookup maps for Object, Input, and Enum types
	objMap := make(map[string]types.ParsedObject)
	for _, o := range summary.ObjectTypes {
		objMap[o.Name] = o
	}
	inMap := make(map[string]types.ParsedObject)
	for _, in := range summary.InputTypes {
		inMap[in.Name] = in
	}
	enumMap := make(map[string]types.ParsedEnum)
	for _, en := range summary.EnumTypes {
		enumMap[en.Name] = en
	}

	// Generate Queries
	for _, q := range summary.Queries {
		ops = append(ops, buildOp(c, endpointURL, "Query", "query", q, objMap, inMap, enumMap))
	}

	// Generate Mutations
	for _, m := range summary.Mutations {
		ops = append(ops, buildOp(c, endpointURL, "Mutation", "mutation", m, objMap, inMap, enumMap))
	}

	return ops
}

func buildOp(
	c *client.GQLClient,
	endpointURL, opLabel, opKeyword string,
	field types.ParsedField,
	objMap map[string]types.ParsedObject,
	inMap map[string]types.ParsedObject,
	enumMap map[string]types.ParsedEnum,
) types.GeneratedOperation {
	var argLiterals []string
	variables := make(map[string]interface{})

	for _, a := range field.Args {
		dummyVal, gqlLiteral := sampleValueForType(a.Name, a.BaseType, a.TypeString, inMap, enumMap, 0)
		variables[a.Name] = dummyVal
		argLiterals = append(argLiterals, fmt.Sprintf("%s: %s", a.Name, gqlLiteral))
	}

	argCall := ""
	if len(argLiterals) > 0 {
		argCall = "(" + strings.Join(argLiterals, ", ") + ")"
	}

	selectionSet := buildSelectionSet(field.BaseType, objMap)
	queryStr := fmt.Sprintf("%s %s_%s {\n  %s%s%s\n}",
		opKeyword, opLabel, sanitizeIdentifier(field.Name), field.Name, argCall, selectionSet)

	payloadBytes, _ := json.Marshal(map[string]interface{}{
		"query": queryStr,
	})
	bodyJSON := string(payloadBytes)

	return types.GeneratedOperation{
		OperationType: opLabel,
		Name:          field.Name,
		ReturnType:    field.ReturnType,
		Description:   field.Description,
		IsSensitive:   field.Sensitive,
		SensitiveWhy:  field.SensitiveReason,
		QueryString:   queryStr,
		Variables:     variables,
		CurlCommand:   c.FormatCurl(endpointURL, "POST", "application/json", bodyJSON),
		BurpRequest:   buildBurpHTTP(c, endpointURL, bodyJSON),
	}
}

func buildSelectionSet(baseType string, objMap map[string]types.ParsedObject) string {
	builtInScalars := map[string]bool{
		"String": true, "Int": true, "Float": true, "Boolean": true, "ID": true,
	}
	if builtInScalars[baseType] {
		return ""
	}

	obj, exists := objMap[baseType]
	if !exists || len(obj.Fields) == 0 {
		return " {\n    __typename\n  }"
	}

	var selected []string
	selected = append(selected, "__typename")
	for _, f := range obj.Fields {
		if len(f.Args) > 0 {
			continue
		}
		if builtInScalars[f.BaseType] {
			selected = append(selected, f.Name)
		}
		if len(selected) >= 8 {
			break
		}
	}

	return " {\n    " + strings.Join(selected, "\n    ") + "\n  }"
}

func sampleValueForType(
	argName, baseType, fullType string,
	inMap map[string]types.ParsedObject,
	enumMap map[string]types.ParsedEnum,
	depth int,
) (interface{}, string) {
	isList := strings.HasPrefix(fullType, "[")

	var scalarVal interface{}
	var literal string

	switch baseType {
	case "Int":
		scalarVal = 1
		literal = "1"
	case "Float":
		scalarVal = 1.0
		literal = "1.0"
	case "Boolean":
		scalarVal = true
		literal = "true"
	case "ID":
		scalarVal = "1"
		literal = `"1"`
	case "String":
		lower := strings.ToLower(argName)
		switch {
		case strings.Contains(lower, "email"):
			scalarVal = "test@example.com"
			literal = `"test@example.com"`
		case strings.Contains(lower, "url") || strings.Contains(lower, "uri") || strings.Contains(lower, "webhook"):
			scalarVal = "https://example.com/callback"
			literal = `"https://example.com/callback"`
		case strings.Contains(lower, "id"):
			scalarVal = "1"
			literal = `"1"`
		default:
			scalarVal = "test"
			literal = `"test"`
		}
	default:
		if en, ok := enumMap[baseType]; ok && len(en.Values) > 0 {
			scalarVal = en.Values[0]
			literal = en.Values[0]
		} else if inObj, ok := inMap[baseType]; ok && depth < 2 {
			objVal := make(map[string]interface{})
			var kvPairs []string
			for i, f := range inObj.Fields {
				if i >= 5 {
					break
				}
				v, lit := sampleValueForType(f.Name, f.BaseType, f.ReturnType, inMap, enumMap, depth+1)
				objVal[f.Name] = v
				kvPairs = append(kvPairs, fmt.Sprintf("%s: %s", f.Name, lit))
			}
			scalarVal = objVal
			literal = "{" + strings.Join(kvPairs, ", ") + "}"
		} else {
			scalarVal = "test"
			literal = `"test"`
		}
	}

	if isList {
		return []interface{}{scalarVal}, "[" + literal + "]"
	}
	return scalarVal, literal
}

func buildBurpHTTP(c *client.GQLClient, endpointURL, bodyJSON string) string {
	u, err := url.Parse(endpointURL)
	pathAndQuery := "/graphql"
	host := "localhost"
	if err == nil {
		host = u.Host
		pathAndQuery = u.RequestURI()
		if pathAndQuery == "" {
			pathAndQuery = "/"
		}
	}

	var lines []string
	lines = append(lines, fmt.Sprintf("POST %s HTTP/1.1", pathAndQuery))
	lines = append(lines, fmt.Sprintf("Host: %s", host))
	lines = append(lines, fmt.Sprintf("User-Agent: %s", c.UserAgent))
	lines = append(lines, "Content-Type: application/json")
	lines = append(lines, "Accept: application/json")
	for k, v := range c.CustomHeaders {
		lines = append(lines, fmt.Sprintf("%s: %s", k, v))
	}
	if c.Cookies != "" {
		lines = append(lines, fmt.Sprintf("Cookie: %s", c.Cookies))
	}
	lines = append(lines, fmt.Sprintf("Content-Length: %d", len(bodyJSON)))
	lines = append(lines, "Connection: close")
	lines = append(lines, "")
	lines = append(lines, bodyJSON)
	return strings.Join(lines, "\r\n")
}

func sanitizeIdentifier(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "Op"
	}
	return b.String()
}

// PrintGeneratedOperations renders a concise preview of auto-generated Queries & Mutations in the terminal
func PrintGeneratedOperations(ops []types.GeneratedOperation, noColor bool) {
	if len(ops) == 0 {
		return
	}
	cCyanBold := "\033[36m\033[1m"
	cYellowBold := "\033[33m\033[1m"
	cGreen := "\033[32m"
	cGray := "\033[90m"
	cReset := "\033[0m"
	if noColor {
		cCyanBold, cYellowBold, cGreen, cGray, cReset = "", "", "", "", ""
	}

	fmt.Printf("\n%s[*] Auto-Generated Ready-to-Test Queries & Mutations (%d total)%s\n", cCyanBold, len(ops), cReset)

	// Show sensitive operations first, up to 8 samples in terminal (all are saved in report)
	var prioritized []types.GeneratedOperation
	for _, op := range ops {
		if op.IsSensitive {
			prioritized = append(prioritized, op)
		}
	}
	for _, op := range ops {
		if !op.IsSensitive {
			prioritized = append(prioritized, op)
		}
	}

	limit := len(prioritized)
	if limit > 6 {
		limit = 6
	}
	for i := 0; i < limit; i++ {
		op := prioritized[i]
		tag := fmt.Sprintf("[%s] %s → %s", op.OperationType, op.Name, op.ReturnType)
		if op.IsSensitive {
			tag += " [★ SENSITIVE: " + op.SensitiveWhy + "]"
		}
		fmt.Printf("\n  %s▸ %s%s\n", cYellowBold, tag, cReset)
		for _, line := range strings.Split(op.QueryString, "\n") {
			fmt.Printf("    %s%s%s\n", cGray, line, cReset)
		}
		fmt.Printf("    %sCurl PoC:%s\n    %s\n", cGreen, cReset, strings.ReplaceAll(op.CurlCommand, "\n", "\n    "))
	}
	if len(prioritized) > limit {
		fmt.Printf("\n  %s... plus %d more generated queries/mutations (use -o report.json or -md report.md to export all).%s\n", cGray, len(prioritized)-limit, cReset)
	}
}
