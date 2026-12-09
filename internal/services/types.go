// Package services defines service metadata, the declarative registry, API
// catalogs, and the hardened HTTP upstream client.
package services

// ServiceID identifies a supported self-hosted upstream service.
type ServiceID string

const (
	ServiceMiniflux    ServiceID = "miniflux"
	ServiceKarakeep    ServiceID = "karakeep"
	ServiceSearXNG     ServiceID = "searxng"
	ServiceProxmox     ServiceID = "proxmox"
	ServiceAdGuard     ServiceID = "adguard"
	ServiceTelltaleDNS ServiceID = "telltaledns"
	ServiceNextDNS     ServiceID = "nextdns"
)

// AuthType specifies how credentials are attached to upstream requests.
type AuthType string

const (
	AuthNone   AuthType = "none"
	AuthBearer AuthType = "bearer"
	AuthHeader AuthType = "header"
	AuthStatic AuthType = "static"
)

// ServiceAuth configures authentication for an upstream service.
type ServiceAuth struct {
	Type       AuthType
	TokenEnv   string // used by AuthBearer and AuthHeader
	HeaderName string // used by AuthHeader and AuthStatic
	Value      string // used by AuthStatic
}

// ServiceDefinition describes a configured, enabled upstream service.
type ServiceDefinition struct {
	ID                ServiceID
	Title             string
	BaseURL           string
	Auth              ServiceAuth
	ReadAuth          *ServiceAuth
	DefaultPathPrefix string
	TimeoutMs         int
	PingPath          string
	InsecureTLS       bool
}

// ServiceMethod is an allowed HTTP method for service requests.
type ServiceMethod string

const (
	MethodGET    ServiceMethod = "GET"
	MethodPOST   ServiceMethod = "POST"
	MethodPUT    ServiceMethod = "PUT"
	MethodPATCH  ServiceMethod = "PATCH"
	MethodDELETE ServiceMethod = "DELETE"
)

// ServiceMethods lists every allowed HTTP method.
var ServiceMethods = []ServiceMethod{
	MethodGET,
	MethodPOST,
	MethodPUT,
	MethodPATCH,
	MethodDELETE,
}

// IsValidMethod checks whether m is one of ServiceMethods.
func IsValidMethod(m ServiceMethod) bool {
	switch m {
	case MethodGET, MethodPOST, MethodPUT, MethodPATCH, MethodDELETE:
		return true
	default:
		return false
	}
}

// RequestInput captures an upstream API request from an MCP tool call.
type RequestInput struct {
	Method    ServiceMethod
	Path      string
	Query     map[string]any // string | number | bool | []any
	Body      any
	Headers   map[string]string
	Fields    []string
	MaxLength int
}
