package oauth2

const (
	tlsClientAuth           = "tls_client_auth"
	selfSignedTLSClientAuth = "self_signed_tls_client_auth"
)

func (c *clientParams) certificateAuth() bool {
	return c.ClientAuth == tlsClientAuth || c.ClientAuth == selfSignedTLSClientAuth
}

func (c *clientParams) defaultAuth(fallback string) {
	if c.ClientAuth != "" {
		return
	}
	c.ClientAuth = fallback
	if c.TLSCert != "" && c.ClientSecret == "" {
		c.ClientAuth = tlsClientAuth
	}
}
