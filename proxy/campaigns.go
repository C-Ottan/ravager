// ── proxy/campaigns.go ───────────────────────────────────────
package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Campaign binds one phishlet to the domain it answers on.
//
// Several campaigns run at the same time, so each needs its own domain: two
// phishlets that both want login.<domain> cannot share one name. The domain
// here is what the phishlet is retargeted at when it loads, exactly as the
// -domain flag does for a single-phishlet run.
type Campaign struct {
	Phishlet string `json:"phishlet"` // bare name, no path and no extension
	Domain   string `json:"domain"`   // empty keeps the phishlet's own domain
	Enabled  bool   `json:"enabled"`
}

// Name is the bare phishlet name. Lures, captures and webhooks all identify a
// campaign by this string.
func (c *Campaign) Name() string {
	return strings.TrimSuffix(filepath.Base(strings.TrimSpace(c.Phishlet)), filepath.Ext(c.Phishlet))
}

// FilePath is where the phishlet lives relative to the working directory.
func (c *Campaign) FilePath() string {
	return filepath.Join("phishlets", c.Name()+".json")
}

// CampaignStore keeps the campaign list and mirrors it to disk.
type CampaignStore struct {
	mu    sync.RWMutex
	items map[string]*Campaign
	path  string
	dir   string
}

// Dir is where phishlet files live. Tests point it at a temporary directory.
func (cs *CampaignStore) Dir() string {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	if cs.dir == "" {
		return "phishlets"
	}
	return cs.dir
}

// SetDir relocates the phishlet directory.
func (cs *CampaignStore) SetDir(d string) {
	cs.mu.Lock()
	cs.dir = d
	cs.mu.Unlock()
}

// FilePath resolves a campaign's phishlet file inside the store's directory.
func (cs *CampaignStore) FilePath(c *Campaign) string {
	return filepath.Join(cs.Dir(), c.Name()+".json")
}

// NewCampaignStore loads campaigns from path. An empty path keeps the store
// memory-only, which is what tests want.
func NewCampaignStore(path string) *CampaignStore {
	cs := &CampaignStore{items: make(map[string]*Campaign), path: path}
	if path != "" {
		cs.load()
	}
	return cs
}

func (cs *CampaignStore) load() {
	data, err := os.ReadFile(cs.path)
	if err != nil {
		return
	}
	var list []*Campaign
	if json.Unmarshal(data, &list) != nil {
		return
	}
	for _, c := range list {
		if c == nil || c.Name() == "" {
			continue
		}
		c.Phishlet = c.Name()
		c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
		cs.items[c.Name()] = c
	}
}

// save rewrites the campaign file. Callers hold the write lock.
func (cs *CampaignStore) save() {
	if cs.path == "" {
		return
	}
	list := make([]*Campaign, 0, len(cs.items))
	for _, c := range cs.items {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name() < list[j].Name() })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	if dir := filepath.Dir(cs.path); dir != "" {
		os.MkdirAll(dir, 0o700)
	}
	os.WriteFile(cs.path, data, 0o600)
}

// List returns every known campaign sorted by name.
func (cs *CampaignStore) List() []*Campaign {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	out := make([]*Campaign, 0, len(cs.items))
	for _, c := range cs.items {
		cp := *c
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Enabled returns the campaigns that should be serving traffic.
func (cs *CampaignStore) Enabled() []*Campaign {
	all := cs.List()
	out := make([]*Campaign, 0, len(all))
	for _, c := range all {
		if c.Enabled {
			out = append(out, c)
		}
	}
	return out
}

// Get returns a campaign by phishlet name.
func (cs *CampaignStore) Get(name string) (*Campaign, bool) {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	c, ok := cs.items[name]
	if !ok {
		return nil, false
	}
	cp := *c
	return &cp, true
}

// Put inserts or replaces a campaign. The name must be bare: a phishlet name
// that carries a path could be used to read outside the phishlets directory.
func (cs *CampaignStore) Put(c Campaign) error {
	name := c.Name()
	if name == "" {
		return fmt.Errorf("campaign needs a phishlet name")
	}
	if name != strings.TrimSpace(c.Phishlet) {
		return fmt.Errorf("phishlet name must be bare: %q", c.Phishlet)
	}
	c.Phishlet = name
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.items[name] = &c
	cs.save()
	return nil
}

// Delete removes a campaign.
func (cs *CampaignStore) Delete(name string) bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if _, ok := cs.items[name]; !ok {
		return false
	}
	delete(cs.items, name)
	cs.save()
	return true
}

// Len reports how many campaigns exist, enabled or not.
func (cs *CampaignStore) Len() int {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return len(cs.items)
}
