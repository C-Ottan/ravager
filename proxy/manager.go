// ── proxy/manager.go ─────────────────────────────────────────
package proxy

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Manager owns the live set of campaigns.
//
// Each enabled campaign is loaded into its own ConfigManager and Engine, then
// the engines are joined by an EngineSet that routes on hostname. Rebuilding
// swaps the whole set under one lock so a request either sees the previous
// campaigns or the new ones, never a half-built mixture.
type Manager struct {
	store     *DataStore
	lures     *LureStore
	campaigns *CampaignStore

	mu      sync.RWMutex
	set     *EngineSet
	configs map[string]*ConfigManager
}

func NewManager(store *DataStore, lures *LureStore, campaigns *CampaignStore) *Manager {
	return &Manager{
		store:     store,
		lures:     lures,
		campaigns: campaigns,
		configs:   make(map[string]*ConfigManager),
	}
}

// Build loads every enabled campaign and swaps in a new engine set. A failure
// leaves the previously running set untouched, so a bad edit never takes the
// proxy down.
func (m *Manager) Build() error {
	camps := m.campaigns.Enabled()

	configs := make(map[string]*ConfigManager, len(camps))
	engines := make([]*Engine, 0, len(camps))
	webhooks := make(map[string]*WebhookNotifier, len(camps))

	for _, c := range camps {
		cm := NewConfigManager()
		if c.Domain != "" {
			cm.SetDomainOverride(c.Domain)
		}
		// A campaign whose file was removed by hand must not take the whole
		// proxy down: skip it and say so.
		if err := cm.LoadFromFile(m.campaigns.FilePath(c)); err != nil {
			log.Printf("[RAVAGER] skipping campaign %s: %v", c.Name(), err)
			continue
		}
		// Heal a stored domain that names one of the phishlet's own hosts
		// (login.example.com): left alone it builds login.login.example.com
		// and breaks every lure, redirect rewrite and certificate check.
		if p := cm.Get(); p != nil {
			if base := NormalizeBaseDomain(c.Domain, p); base != "" && base != c.Domain {
				log.Printf("[RAVAGER] campaign %s: %q is a phish host, using base domain %q", c.Name(), c.Domain, base)
				c.Domain = base
				cm.SetDomainOverride(base)
				if err := cm.LoadFromFile(m.campaigns.FilePath(c)); err != nil {
					log.Printf("[RAVAGER] skipping campaign %s: %v", c.Name(), err)
					continue
				}
				if err := m.campaigns.Put(*c); err != nil {
					log.Printf("[RAVAGER] campaign %s: persist base domain: %v", c.Name(), err)
				}
			}
		}
		p := cm.Get()
		e, err := NewEngine(cm, m.store, m.lures)
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name(), err)
		}
		configs[p.Name] = cm
		engines = append(engines, e)
		if n := NewWebhookNotifier(p.Webhook); n != nil {
			webhooks[p.Name] = n
		}
	}

	set, err := NewEngineSet(engines)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.set = set
	m.configs = configs
	m.mu.Unlock()

	m.store.SetWebhooks(webhooks)

	names := make([]string, 0, len(engines))
	for _, e := range engines {
		names = append(names, e.Name()+"@"+e.Domain())
	}
	sort.Strings(names)
	if len(names) == 0 {
		log.Printf("[RAVAGER] no campaigns enabled — every request will 404")
	} else {
		log.Printf("[RAVAGER] %d campaign(s) live: %s", len(names), strings.Join(names, ", "))
	}
	return nil
}

// ServeHTTP routes the request to the campaign that owns its host.
func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	set := m.set
	m.mu.RUnlock()
	if set == nil {
		http.NotFound(w, r)
		return
	}
	set.ServeHTTP(w, r)
}

// Set returns the live engine set.
func (m *Manager) Set() *EngineSet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.set
}

// Campaigns returns the backing campaign store.
func (m *Manager) Campaigns() *CampaignStore { return m.campaigns }

// Config returns the loaded config manager for a phishlet.
func (m *Manager) Config(name string) *ConfigManager {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.configs[name]
}

// Phishlet returns the parsed phishlet for a campaign.
func (m *Manager) Phishlet(name string) *Phishlet {
	if cm := m.Config(name); cm != nil {
		return cm.Get()
	}
	return nil
}

// Configs returns every loaded phishlet keyed by name.
func (m *Manager) Configs() map[string]*Phishlet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]*Phishlet, len(m.configs))
	for name, cm := range m.configs {
		if p := cm.Get(); p != nil {
			out[name] = p
		}
	}
	return out
}

// Primary returns the first loaded campaign, for the endpoints that still
// speak about a single phishlet.
func (m *Manager) Primary() *ConfigManager {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make([]string, 0, len(m.configs))
	for name := range m.configs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		return m.configs[name]
	}
	return nil
}

// Enable turns a campaign on or off and rebuilds.
func (m *Manager) Enable(name string, on bool) error {
	c, ok := m.campaigns.Get(name)
	if !ok {
		c = &Campaign{Phishlet: name}
	}
	c.Enabled = on
	if err := m.campaigns.Put(*c); err != nil {
		return err
	}
	return m.Build()
}

// SetDomain points a campaign at a different domain and rebuilds.
func (m *Manager) SetDomain(name, domain string) error {
	c, ok := m.campaigns.Get(name)
	if !ok {
		return fmt.Errorf("unknown campaign %q", name)
	}
	c.Domain = domain
	if err := m.campaigns.Put(*c); err != nil {
		return err
	}
	return m.Build()
}

// UnbindDomain clears a campaign's domain and disables it, leaving the
// phishlet file and its lures on disk so the same phishlet can be bound to a
// new domain later without re-uploading it.
func (m *Manager) UnbindDomain(name string) error {
	c, ok := m.campaigns.Get(name)
	if !ok {
		return fmt.Errorf("unknown campaign %q", name)
	}
	c.Domain = ""
	c.Enabled = false
	if err := m.campaigns.Put(*c); err != nil {
		return err
	}
	return m.Build()
}

// AddCampaign registers a phishlet file and rebuilds. The file must parse
// before it is recorded, so a broken phishlet cannot replace a working set.
func (m *Manager) AddCampaign(name, domain string, enabled bool) error {
	cm := NewConfigManager()
	if domain != "" {
		cm.SetDomainOverride(domain)
	}
	if err := cm.LoadFromFile(m.campaigns.FilePath(&Campaign{Phishlet: name})); err != nil {
		return err
	}
	if err := m.campaigns.Put(Campaign{Phishlet: name, Domain: domain, Enabled: enabled}); err != nil {
		return err
	}
	return m.Build()
}

// RemoveCampaign drops a phishlet from the campaign list and deletes its file,
// then rebuilds so nothing keeps serving a phishlet that is gone.
func (m *Manager) RemoveCampaign(name string) error {
	file := filepath.Join(m.campaigns.Dir(), name+".json")
	if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
		return err
	}
	m.campaigns.Delete(name)
	return m.Build()
}

// Reload re-reads every enabled phishlet from disk and rebuilds.
func (m *Manager) Reload() error {
	for _, c := range m.campaigns.Enabled() {
		cm := m.Config(c.Name())
		if cm == nil {
			continue
		}
		if err := cm.LoadFromFile(m.campaigns.FilePath(c)); err != nil {
			return fmt.Errorf("%s: %w", c.Name(), err)
		}
	}
	return m.Build()
}

// ReloadOne re-reads a single phishlet from disk and rebuilds.
func (m *Manager) ReloadOne(name string) error {
	c, ok := m.campaigns.Get(name)
	if !ok {
		return fmt.Errorf("unknown campaign %q", name)
	}
	cm := m.Config(name)
	if cm == nil {
		cm = NewConfigManager()
		if c.Domain != "" {
			cm.SetDomainOverride(c.Domain)
		}
	}
	if err := cm.LoadFromFile(m.campaigns.FilePath(c)); err != nil {
		return err
	}
	return m.Build()
}
