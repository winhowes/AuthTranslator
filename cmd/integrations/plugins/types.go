package plugins

// AuthPluginConfig mirrors the main application's plugin config.
type AuthPluginConfig struct {
	Type   string                 `json:"type" yaml:"type"`
	Params map[string]interface{} `json:"params" yaml:"params"`
}

// Integration mirrors the main application's integration structure.
type Integration struct {
	Name                string             `json:"name" yaml:"name"`
	Destination         string             `json:"destination" yaml:"destination"`
	InRateLimit         int                `json:"in_rate_limit" yaml:"in_rate_limit"`
	OutRateLimit        int                `json:"out_rate_limit" yaml:"out_rate_limit"`
	IncomingAuth        []AuthPluginConfig `json:"incoming_auth" yaml:"incoming_auth"`
	OutgoingAuth        []AuthPluginConfig `json:"outgoing_auth" yaml:"outgoing_auth"`
	CredentialSelection string             `json:"credential_selection,omitempty" yaml:"credential_selection,omitempty"`
	RateLimitWindow     string             `json:"rate_limit_window" yaml:"rate_limit_window,omitempty"`
	RateLimitStrategy   string             `json:"rate_limit_strategy,omitempty" yaml:"rate_limit_strategy,omitempty"`

	IdleConnTimeout       string `json:"idle_conn_timeout,omitempty" yaml:"idle_conn_timeout,omitempty"`
	TLSHandshakeTimeout   string `json:"tls_handshake_timeout,omitempty" yaml:"tls_handshake_timeout,omitempty"`
	ResponseHeaderTimeout string `json:"response_header_timeout,omitempty" yaml:"response_header_timeout,omitempty"`
	TLSCA                 string `json:"tls_ca,omitempty" yaml:"tls_ca,omitempty"`
	DisableKeepAlives     bool   `json:"disable_keep_alives,omitempty" yaml:"disable_keep_alives,omitempty"`
	MaxIdleConns          int    `json:"max_idle_conns,omitempty" yaml:"max_idle_conns,omitempty"`
	MaxIdleConnsPerHost   int    `json:"max_idle_conns_per_host,omitempty" yaml:"max_idle_conns_per_host,omitempty"`
}
