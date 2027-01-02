package credentials

import (
	"net/http"
	"sync"
)

// ProviderTokens keeps one active identity per secret backend. Switching
// identities or reloading the configuration detaches any in-flight refresh.
type ProviderTokens[K comparable] struct {
	mu       sync.Mutex
	identity K
	cache    *Cache
}

// ClearProviderTokens detaches the active cache without waiting for I/O.
func (p *ProviderTokens[K]) ClearProviderTokens() {
	p.mu.Lock()
	var zero K
	p.identity, p.cache = zero, nil
	p.mu.Unlock()
}

func (p *ProviderTokens[K]) cacheFor(identity K) *Cache {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cache == nil || p.identity != identity {
		p.identity = identity
		p.cache = &Cache{allowMissingExpiry: true}
	}
	return p.cache
}

// ReadSecret authenticates one request. Only a 401 retires the token used
// for this read. A 403 can be specific to the requested resource.
func (p *ProviderTokens[K]) ReadSecret(client *http.Client, req *http.Request, identity K, fetch FetchToken) ([]byte, error) {
	cache := p.cacheFor(identity)
	token, err := cache.Get(req.Context(), fetch)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	data, _, err := Request(client, req)
	if err == StatusError(http.StatusUnauthorized) {
		cache.Invalidate(token, "")
	}
	return data, err
}
