package types

import "time"

// Options holds all CLI flags and runtime configuration
type Options struct {
	SingleURL       string
	URLListFile     string
	WordlistFile    string
	Threads         int
	Timeout         int
	RateLimit       int // requests per second (0 = unlimited)
	ProxyURL        string
	Headers         []string
	Cookies         string
	BearerToken     string
	UserAgent       string
	VerifySSL       bool
	ScrapeJS        bool
	AutoRun         bool
	DirectEndpoint  bool // if true (-t flag), skip wordlist discovery and treat URL directly as GraphQL endpoint
	MinimalSchema   bool
	SkipVulnScan    bool
	SkipQueryGen    bool
	EvidenceDir     string
	SchemaDumpDir   string
	OutputJSON      string
	OutputMarkdown  string
	JSONStdout      bool
	Verbose         bool
	Silent          bool
	NoColor         bool
	CustomPathsOnly bool
}

// DiscoveredEndpoint represents a confirmed GraphQL endpoint or IDE
type DiscoveredEndpoint struct {
	Index           int               `json:"index"`
	BaseTarget      string            `json:"base_target"`
	EndpointURL     string            `json:"endpoint_url"`
	StatusCode      int               `json:"status_code"`
	LatencyMs       int64             `json:"latency_ms"`
	AllowedMethods  []string          `json:"allowed_methods"`
	DetectionMethod string            `json:"detection_method"`
	EngineHint      string            `json:"engine_hint,omitempty"`
	IDEType         string            `json:"ide_type,omitempty"`
	DiscoveredFrom  string            `json:"discovered_from"` // "wordlist", "direct-url", "js-scrape"
	ResponseSample  string            `json:"response_sample,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
}

// VulnFinding represents a verified GraphQL security misconfiguration or weakness
// Upgraded from davidfortytwo/graphql-scanner with verification & evidence support
type VulnFinding struct {
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	Severity     string                 `json:"severity"` // HIGH, MEDIUM, LOW, INFO
	Verified     bool                   `json:"verified"`
	Status       int                    `json:"http_status"`
	LatencySec   float64                `json:"latency_s"`
	Description  string                 `json:"description"`
	Fragment     string                 `json:"fragment,omitempty"`
	EvidenceObj  map[string]interface{} `json:"evidence,omitempty"`
	RawResponse  string                 `json:"raw,omitempty"`
	VerifyCurl   string                 `json:"verify_curl"`
	RedactedCurl string                 `json:"redacted_verify_curl,omitempty"`
	Remediation  string                 `json:"remediation"`
	EvidenceJSON string                 `json:"evidence_json_path,omitempty"`
	EvidenceTXT  string                 `json:"evidence_txt_path,omitempty"`
}

// GeneratedOperation holds an auto-generated GraphQL query/mutation with curl & Burp templates
type GeneratedOperation struct {
	OperationType string                 `json:"operation_type"` // Query, Mutation, Subscription
	Name          string                 `json:"name"`
	ReturnType    string                 `json:"return_type"`
	Description   string                 `json:"description,omitempty"`
	IsSensitive   bool                   `json:"is_sensitive"`
	SensitiveWhy  string                 `json:"sensitive_reason,omitempty"`
	QueryString   string                 `json:"query_string"`
	Variables     map[string]interface{} `json:"variables,omitempty"`
	CurlCommand   string                 `json:"curl_command"`
	BurpRequest   string                 `json:"burp_request"`
}

// EndpointReport aggregates everything found for a single GraphQL endpoint
type EndpointReport struct {
	Endpoint            DiscoveredEndpoint   `json:"endpoint"`
	IntrospectionActive bool                 `json:"introspection_enabled"`
	BypassMethodUsed    string               `json:"bypass_method_used,omitempty"`
	SchemaFileSaved     string               `json:"schema_file_saved,omitempty"`
	SchemaSummary       *SchemaSummary       `json:"schema_summary,omitempty"`
	RawSchema           *IntrospectionSchema `json:"raw_schema,omitempty"`
	SuggestedFields     []string             `json:"suggested_fields,omitempty"`
	Findings            []VulnFinding        `json:"security_findings"`
	GeneratedOps        []GeneratedOperation `json:"generated_operations,omitempty"`
	ScannedAt           time.Time            `json:"scanned_at"`
}

// SchemaSummary holds parsed high-level statistics and structured schema items
type SchemaSummary struct {
	QueryTypeName        string         `json:"query_type_name"`
	MutationTypeName     string         `json:"mutation_type_name,omitempty"`
	SubscriptionTypeName string         `json:"subscription_type_name,omitempty"`
	TotalTypes           int            `json:"total_types"`
	Queries              []ParsedField  `json:"queries"`
	Mutations            []ParsedField  `json:"mutations"`
	Subscriptions        []ParsedField  `json:"subscriptions"`
	DeprecatedFields     []ParsedField  `json:"deprecated_fields,omitempty"`
	ObjectTypes          []ParsedObject `json:"object_types"`
	InputTypes           []ParsedObject `json:"input_types"`
	EnumTypes            []ParsedEnum   `json:"enum_types"`
	Directives           []DirectiveDef `json:"directives,omitempty"`
	SensitiveItems       []SensitiveHit `json:"sensitive_items"`
}

type ParsedField struct {
	ParentType        string      `json:"parent_type,omitempty"`
	Name              string      `json:"name"`
	Description       string      `json:"description,omitempty"`
	Args              []ParsedArg `json:"args,omitempty"`
	ReturnType        string      `json:"return_type"`
	BaseType          string      `json:"base_type"`
	IsDeprecated      bool        `json:"is_deprecated,omitempty"`
	DeprecationReason string      `json:"deprecation_reason,omitempty"`
	Sensitive         bool        `json:"sensitive,omitempty"`
	SensitiveReason   string      `json:"sensitive_reason,omitempty"`
}

type ParsedArg struct {
	Name         string `json:"name"`
	TypeString   string `json:"type"`
	BaseType     string `json:"base_type"`
	DefaultValue string `json:"default_value,omitempty"`
	Required     bool   `json:"required"`
}

type ParsedObject struct {
	Name        string        `json:"name"`
	Kind        string        `json:"kind"` // OBJECT, INPUT_OBJECT, INTERFACE
	Description string        `json:"description,omitempty"`
	Fields      []ParsedField `json:"fields"`
}

type ParsedEnum struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Values      []string `json:"values"`
}

type SensitiveHit struct {
	Location string `json:"location"` // e.g., "Mutation.resetAdminPassword" or "User.passwordHash"
	Category string `json:"category"` // e.g., "Auth/Credential", "PII/Financial", "Privilege/Admin"
	Reason   string `json:"reason"`
}

// --- Raw GraphQL Introspection JSON Structures ---

type IntrospectionResponse struct {
	Data   *IntrospectionData   `json:"data"`
	Errors []GraphQLErrorObject `json:"errors,omitempty"`
}

type GraphQLErrorObject struct {
	Message    string                 `json:"message"`
	Extensions map[string]interface{} `json:"extensions,omitempty"`
}

type IntrospectionData struct {
	Schema *IntrospectionSchema `json:"__schema"`
	Type   *FullType            `json:"__type,omitempty"`
}

type IntrospectionSchema struct {
	QueryType        *TypeNameRef   `json:"queryType"`
	MutationType     *TypeNameRef   `json:"mutationType"`
	SubscriptionType *TypeNameRef   `json:"subscriptionType"`
	Types            []FullType     `json:"types"`
	Directives       []DirectiveDef `json:"directives,omitempty"`
}

type TypeNameRef struct {
	Name string `json:"name"`
}

type FullType struct {
	Kind          string       `json:"kind"`
	Name          string       `json:"name"`
	Description   string       `json:"description"`
	Fields        []FieldDef   `json:"fields"`
	InputFields   []InputValue `json:"inputFields"`
	Interfaces    []TypeRef    `json:"interfaces"`
	EnumValues    []EnumVal    `json:"enumValues"`
	PossibleTypes []TypeRef    `json:"possibleTypes"`
}

type FieldDef struct {
	Name              string       `json:"name"`
	Description       string       `json:"description"`
	Args              []InputValue `json:"args"`
	Type              TypeRef      `json:"type"`
	IsDeprecated      bool         `json:"isDeprecated"`
	DeprecationReason string       `json:"deprecationReason"`
}

type InputValue struct {
	Name         string  `json:"name"`
	Description  string  `json:"description"`
	Type         TypeRef `json:"type"`
	DefaultValue *string `json:"defaultValue"`
}

type TypeRef struct {
	Kind   string   `json:"kind"`
	Name   *string  `json:"name"`
	OfType *TypeRef `json:"ofType"`
}

type EnumVal struct {
	Name              string `json:"name"`
	Description       string `json:"description"`
	IsDeprecated      bool   `json:"isDeprecated"`
	DeprecationReason string `json:"deprecationReason"`
}

type DirectiveDef struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Locations   []string     `json:"locations"`
	Args        []InputValue `json:"args"`
}
