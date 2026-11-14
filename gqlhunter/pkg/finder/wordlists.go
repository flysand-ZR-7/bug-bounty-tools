package finder

import "regexp"

// DefaultGraphQLPaths contains battle-tested GraphQL API & IDE endpoints used in bug bounty recon
var DefaultGraphQLPaths = []string{
	"/graphql",
	"/api/graphql",
	"/v1/graphql",
	"/v2/graphql",
	"/v3/graphql",
	"/api/v1/graphql",
	"/api/v2/graphql",
	"/api/v3/graphql",
	"/gql",
	"/api/gql",
	"/v1/gql",
	"/v2/gql",
	"/query",
	"/api/query",
	"/v1/query",
	"/graphql/v1",
	"/graphql/v2",
	"/graphql/api",
	"/graphiql",
	"/api/graphiql",
	"/v1/graphiql",
	"/playground",
	"/graphql-playground",
	"/api/playground",
	"/altair",
	"/explorer",
	"/graphql-explorer",
	"/sandbox",
	"/apollo",
	"/console",
	"/graphql/console",
	"/hasura/v1/graphql",
	"/v1alpha1/graphql",
	"/v1beta1/graphql",
	"/admin/graphql",
	"/admin/api/graphql",
	"/internal/graphql",
	"/private/graphql",
	"/public/graphql",
	"/gateway/graphql",
	"/federation/graphql",
	"/bff/graphql",
	"/mobile/graphql",
	"/web/graphql",
	"/app/graphql",
	"/service/graphql",
	"/services/graphql",
	"/core/graphql",
	"/auth/graphql",
	"/user/graphql",
	"/users/graphql",
	"/portal/graphql",
	"/wp-graphql",
	"/index.php?graphql",
	"/graphql.php",
	"/cms/graphql",
	"/content/graphql",
	"/shop/graphql",
	"/storefront/api/graphql",
	"/magento/graphql",
	"/strapi/graphql",
	"/directus/graphql",
	"/parse/graphql",
	"/subgraphs/name/graphql",
	"/graphql/schema.json",
	"/graphql/schema",
}

// ScriptSrcRegex extracts <script src="..."> URLs from HTML pages
var ScriptSrcRegex = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"'>]+\.js(?:\?[^"'>]*)?)["']`)

// JSEndpointRegexes finds hidden GraphQL endpoints inside JavaScript bundles
var JSEndpointRegexes = []*regexp.Regexp{
	regexp.MustCompile(`["']((?:https?://[^"'\s]+)?/(?:[a-zA-Z0-9_\-]+/)*(?:graphql|gql|graphiql|query)(?:/[a-zA-Z0-9_\-]*)?)["']`),
	regexp.MustCompile(`(?i)(?:graphqlEndpoint|gqlEndpoint|graphqlUrl|apolloUri|uri|endpoint)\s*[:=]\s*["']([^"'\s]{3,120})["']`),
}

// IDESignatures maps HTML/response markers to known GraphQL Interactive IDEs
var IDESignatures = map[string][]string{
	"GraphiQL": {
		"GraphiQL",
		"graphiql.min.js",
		"graphiql.css",
		"React.createElement(GraphiQL",
	},
	"GraphQL Playground": {
		"GraphQL Playground",
		"graphql-playground-react",
		"GraphQLPlayground.init",
	},
	"Apollo Sandbox / Explorer": {
		"embeddable-sandbox",
		"Apollo Sandbox",
		"apollo-server-landing-page",
		"studio-embed",
	},
	"Altair GraphQL Client": {
		"AltairGraphQL",
		"altair-app",
	},
	"Hasura Console": {
		"hasura-console",
		"window.__env",
		"Hasura GraphQL Engine",
	},
}

// EngineSignatures fingerprints backend GraphQL implementations from response bodies or headers
var EngineSignatures = map[string][]string{
	"Apollo Server": {
		"APOLLO_SERVER",
		"INTERNAL_SERVER_ERROR",
		"GRAPHQL_VALIDATION_FAILED",
		"BAD_USER_INPUT",
		"PersistedQueryNotFound",
	},
	"Hasura": {
		"validation-failed",
		"x-hasura-",
		"field \"__typename\" not found in type: 'query_root'",
		"unexpected variables in variableValues",
	},
	"GraphQL Yoga / Envelop": {
		"Yoga",
		"ENVELOP",
	},
	"HotChocolate (.NET)": {
		"HC00",
		"HotChocolate",
	},
	"Graphene / Strawberry (Python)": {
		"Syntax Error GraphQL (",
		"Cannot query field \"__typename\" on type \"Query\"",
		"str_type",
	},
	"gqlgen / graphql-go (Go)": {
		"transport not supported",
		"must provide query string",
		"json body could not be decoded",
	},
	"WPGraphQL (WordPress)": {
		"wp-graphql",
		"graphql-jwt-auth",
	},
	"AWS AppSync": {
		"x-amzn-RequestId",
		"UnauthorizedException",
	},
	"Sangria (Scala)": {
		"SyntaxError",
		"locations",
	},
}
