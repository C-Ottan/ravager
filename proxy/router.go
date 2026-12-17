// ── proxy/router.go ──────────────────────────────────────────
package proxy

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// EngineSet routes a request to the engine that owns its hostname.
//
// Each engine answers for its own set of phish hosts, so several phishlets can
// run at once as long as no two of them claim the same hostname or share a
// phish domain. Requests for a host nobody claims get a 404 rather than
// another campaign's decoy, so one phishlet never impersonates a host it does
// not own.
type EngineSet struct {
	engines  []*Engine
	hosts    map[string]*Engine
	suffix   []domainRoute
	hostList []string
	domains  []string
}

type domainRoute struct {
	domain string
	engine *Engine
}

// NewEngineSet builds the routing table and rejects colliding campaigns.
func NewEngineSet(engines []*Engine) (*EngineSet, error) {
	es := &EngineSet{
		engines: engines,
		hosts:   make(map[string]*Engine),
	}
	owner := make(map[string]string)
	domainOwner := make(map[string]string)

	for _, e := range engines {
		p := e.config.Get()
		if p == nil {
			continue
		}
		domain := strings.ToLower(p.PhishDomain)
		if prev, ok := domainOwner[domain]; ok && prev != p.Name {
			return nil, fmt.Errorf("phishlets %q and %q both claim domain %q — give each campaign its own domain", prev, p.Name, domain)
		}
		domainOwner[domain] = p.Name
		es.suffix = append(es.suffix, domainRoute{domain: domain, engine: e})

		for _, h := range e.Hosts() {
			if prev, ok := owner[h]; ok && prev != p.Name {
				return nil, fmt.Errorf("phishlets %q and %q both claim host %q", prev, p.Name, h)
			}
			owner[h] = p.Name
			es.hosts[h] = e
			es.hostList = append(es.hostList, h)
		}
	}

	// Longest domain first so a subdomain of one campaign never matches a
	// shorter domain that happens to be its suffix.
	sort.Slice(es.suffix, func(i, j int) bool { return len(es.suffix[i].domain) > len(es.suffix[j].domain) })
	sort.Strings(es.hostList)
	for _, s := range es.suffix {
		es.domains = append(es.domains, s.domain)
	}
	return es, nil
}

// Route returns the engine that owns host, or nil when no campaign claims it.
// An exact host match wins; otherwise the longest matching phish domain, so a
// subdomain of one campaign never lands on a shorter domain sharing its suffix.
func (es *EngineSet) Route(host string) *Engine {
	host = strings.ToLower(stripPort(host))
	if e, ok := es.hosts[host]; ok {
		return e
	}
	for _, s := range es.suffix {
		if host == s.domain || strings.HasSuffix(host, "."+s.domain) {
			return s.engine
		}
	}
	return nil
}

// ServeHTTP routes by request host.
func (es *EngineSet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if e := es.Route(r.Host); e != nil {
		e.ServeHTTP(w, r)
		return
	}
	Stats.Miss()
	http.NotFound(w, r)
}

// Hosts lists every hostname any engine answers for.
func (es *EngineSet) Hosts() []string {
	if es == nil {
		return nil
	}
	return append([]string(nil), es.hostList...)
}

// Domains lists the phish domains currently served.
func (es *EngineSet) Domains() []string {
	if es == nil {
		return nil
	}
	return append([]string(nil), es.domains...)
}

// Engines returns the engines in the set.
func (es *EngineSet) Engines() []*Engine {
	if es == nil {
		return nil
	}
	return append([]*Engine(nil), es.engines...)
}

// Engine returns the engine for a phishlet name.
func (es *EngineSet) Engine(name string) *Engine {
	if es == nil {
		return nil
	}
	for _, e := range es.engines {
		if e.Name() == name {
			return e
		}
	}
	return nil
}

// Len reports how many engines are live.
func (es *EngineSet) Len() int {
	if es == nil {
		return 0
	}
	return len(es.engines)
}
