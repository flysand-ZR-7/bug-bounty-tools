package introspection

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/bugbounty-tools/gqlhunter/pkg/types"
)

// ANSI color codes
const (
	cReset   = "\033[0m"
	cBold    = "\033[1m"
	cRed     = "\033[31m"
	cGreen   = "\033[32m"
	cYellow  = "\033[33m"
	cBlue    = "\033[34m"
	cMagenta = "\033[35m"
	cCyan    = "\033[36m"
	cGray    = "\033[90m"
)

func col(noColor bool, colorCode, text string) string {
	if noColor {
		return text
	}
	return colorCode + text + cReset
}

// RenderSchemaViewer prints a comprehensive, structured Introspection Schema View to the terminal
func RenderSchemaViewer(endpointURL string, summary *types.SchemaSummary, methodUsed string, savedFile string, suggestedFields []string, noColor bool) {
	divider := strings.Repeat("═", 78)
	fmt.Printf("\n%s\n", col(noColor, cCyan+cBold, "╔"+divider+"╗"))
	fmt.Printf("%s  %s %s\n", col(noColor, cCyan+cBold, "║"), col(noColor, cBold, "GRAPHQL INTROSPECTION SCHEMA VIEWER"), col(noColor, cGray, "("+endpointURL+")"))
	fmt.Printf("%s\n", col(noColor, cCyan+cBold, "╚"+divider+"╝"))

	if summary == nil {
		fmt.Printf("  %s Introspection is disabled/blocked across all 8 bypass techniques.\n", col(noColor, cYellow, "[!]"))
		if len(suggestedFields) > 0 {
			fmt.Printf("  %s Harvested %d valid schema fields via 'Did you mean...' error suggestions:\n",
				col(noColor, cGreen+cBold, "[+]"), len(suggestedFields))
			fmt.Printf("      %s\n", col(noColor, cCyan, strings.Join(suggestedFields, ", ")))
		}
		return
	}

	fmt.Printf("  %s %s\n", col(noColor, cGreen+cBold, "[✓] Retrieval Method:"), methodUsed)
	if savedFile != "" {
		fmt.Printf("  %s %s\n", col(noColor, cGreen+cBold, "[✓] Raw Schema Saved:"), col(noColor, cCyan, savedFile))
	}

	// Overview Metrics Table
	fmt.Printf("\n  %s\n", col(noColor, cMagenta+cBold, "┌─ Schema Statistics ────────────────────────────────────────────────────────┐"))
	fmt.Printf("  │  Queries: %-6d │ Mutations: %-6d │ Subscriptions: %-6d │ Objects: %-5d │\n",
		len(summary.Queries), len(summary.Mutations), len(summary.Subscriptions), len(summary.ObjectTypes))
	fmt.Printf("  │  Inputs:  %-6d │ Enums:     %-6d │ Deprecated:    %-6d │ Alerts:  %-5d │\n",
		len(summary.InputTypes), len(summary.EnumTypes), len(summary.DeprecatedFields), len(summary.SensitiveItems))
	fmt.Printf("  %s\n", col(noColor, cMagenta+cBold, "└────────────────────────────────────────────────────────────────────────────┘"))

	// 1. Queries Section
	printFieldList(fmt.Sprintf("ROOT QUERIES (%s)", summary.QueryTypeName), summary.Queries, noColor)

	// 2. Mutations Section
	if len(summary.Mutations) > 0 {
		printFieldList(fmt.Sprintf("ROOT MUTATIONS (%s)", summary.MutationTypeName), summary.Mutations, noColor)
	}

	// 3. Subscriptions Section
	if len(summary.Subscriptions) > 0 {
		printFieldList(fmt.Sprintf("ROOT SUBSCRIPTIONS (%s)", summary.SubscriptionTypeName), summary.Subscriptions, noColor)
	}

	// 4. Custom Object Types Summary
	if len(summary.ObjectTypes) > 0 {
		fmt.Printf("\n  %s (%d)\n", col(noColor, cBlue+cBold, "▸ CUSTOM OBJECT & INTERFACE TYPES"), len(summary.ObjectTypes))
		limit := len(summary.ObjectTypes)
		if limit > 25 {
			limit = 25
		}
		for i := 0; i < limit; i++ {
			obj := summary.ObjectTypes[i]
			var fNames []string
			for _, f := range obj.Fields {
				if f.Sensitive {
					fNames = append(fNames, col(noColor, cRed+cBold, f.Name+"*")+":"+f.ReturnType)
				} else {
					fNames = append(fNames, f.Name+":"+col(noColor, cGray, f.ReturnType))
				}
			}
			preview := strings.Join(fNames, ", ")
			if len(preview) > 95 {
				preview = preview[:95] + "..."
			}
			fmt.Printf("    ├─ %-26s { %s }\n", col(noColor, cCyan+cBold, obj.Name), preview)
		}
		if len(summary.ObjectTypes) > limit {
			fmt.Printf("    └─ %s\n", col(noColor, cGray, fmt.Sprintf("... and %d more object types", len(summary.ObjectTypes)-limit)))
		}
	}

	// 5. High-Value Sensitive Fields / Operations Alert Box
	if len(summary.SensitiveItems) > 0 {
		fmt.Printf("\n  %s (%d High-Value Bug Bounty Targets)\n",
			col(noColor, cRed+cBold, "▸ [!] SENSITIVE FIELDS & OPERATIONS DETECTED"), len(summary.SensitiveItems))
		limit := len(summary.SensitiveItems)
		if limit > 30 {
			limit = 30
		}
		for i := 0; i < limit; i++ {
			hit := summary.SensitiveItems[i]
			fmt.Printf("    %s %-34s [%s] — %s\n",
				col(noColor, cRed, "★"),
				col(noColor, cYellow+cBold, hit.Location),
				col(noColor, cMagenta, hit.Category),
				hit.Reason)
		}
		if len(summary.SensitiveItems) > limit {
			fmt.Printf("    ... and %d more sensitive items in full report.\n", len(summary.SensitiveItems)-limit)
		}
	}
}

func printFieldList(title string, fields []types.ParsedField, noColor bool) {
	fmt.Printf("\n  %s (%d)\n", col(noColor, cGreen+cBold, "▸ "+title), len(fields))
	if len(fields) == 0 {
		fmt.Printf("    (none)\n")
		return
	}
	limit := len(fields)
	if limit > 40 {
		limit = 40
	}
	for i := 0; i < limit; i++ {
		f := fields[i]
		prefix := "├─"
		if i == limit-1 && len(fields) <= limit {
			prefix = "└─"
		}

		var argStrs []string
		for _, a := range f.Args {
			argStrs = append(argStrs, fmt.Sprintf("%s: %s", a.Name, col(noColor, cYellow, a.TypeString)))
		}
		argPart := ""
		if len(argStrs) > 0 {
			argPart = "(" + strings.Join(argStrs, ", ") + ")"
		}

		badges := ""
		if f.Sensitive {
			badges += " " + col(noColor, cRed+cBold, "[SENSITIVE]")
		}
		if f.IsDeprecated {
			badges += " " + col(noColor, cYellow, "[DEPRECATED]")
		}

		fmt.Printf("    %s %s%s → %s%s\n",
			prefix,
			col(noColor, cBold, f.Name),
			argPart,
			col(noColor, cCyan, f.ReturnType),
			badges,
		)
	}
	if len(fields) > limit {
		fmt.Printf("    └─ %s\n", col(noColor, cGray, fmt.Sprintf("... and %d more operations", len(fields)-limit)))
	}
}

// RunInteractiveTypeExplorer lets the user interactively inspect specific types/enums/inputs in the terminal
func RunInteractiveTypeExplorer(reader *bufio.Reader, summary *types.SchemaSummary, noColor bool) {
	if summary == nil {
		return
	}
	for {
		fmt.Printf("\n%s Type name to inspect (e.g. 'User', 'inputs', 'enums', 'deprecated'), or press [Enter] to continue: ",
			col(noColor, cCyan+cBold, "[Schema Explorer]"))
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		if cmd == "" || strings.EqualFold(cmd, "c") || strings.EqualFold(cmd, "continue") || strings.EqualFold(cmd, "q") {
			return
		}

		if strings.EqualFold(cmd, "inputs") {
			fmt.Printf("\n  %s (%d)\n", col(noColor, cMagenta+cBold, "INPUT OBJECT TYPES"), len(summary.InputTypes))
			for _, in := range summary.InputTypes {
				fmt.Printf("  • %s\n", col(noColor, cCyan+cBold, in.Name))
				for _, f := range in.Fields {
					fmt.Printf("      - %s: %s\n", f.Name, col(noColor, cYellow, f.ReturnType))
				}
			}
			continue
		}

		if strings.EqualFold(cmd, "enums") {
			fmt.Printf("\n  %s (%d)\n", col(noColor, cMagenta+cBold, "ENUM TYPES"), len(summary.EnumTypes))
			for _, en := range summary.EnumTypes {
				fmt.Printf("  • %-28s = [ %s ]\n", col(noColor, cCyan+cBold, en.Name), strings.Join(en.Values, " | "))
			}
			continue
		}

		if strings.EqualFold(cmd, "deprecated") {
			printFieldList("ALL DEPRECATED FIELDS", summary.DeprecatedFields, noColor)
			continue
		}

		// Search ObjectTypes and InputTypes by name (case-insensitive)
		found := false
		for _, obj := range summary.ObjectTypes {
			if strings.EqualFold(obj.Name, cmd) {
				printFieldList(fmt.Sprintf("%s %s", obj.Kind, obj.Name), obj.Fields, noColor)
				found = true
				break
			}
		}
		if !found {
			for _, in := range summary.InputTypes {
				if strings.EqualFold(in.Name, cmd) {
					printFieldList(fmt.Sprintf("INPUT_OBJECT %s", in.Name), in.Fields, noColor)
					found = true
					break
				}
			}
		}
		if !found {
			fmt.Printf("  %s Type %q not found in schema. Try 'inputs', 'enums', 'deprecated', or an Object name.\n",
				col(noColor, cYellow, "[!]"), cmd)
		}
	}
}
