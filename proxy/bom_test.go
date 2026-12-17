package proxy

import "testing"

func TestParsePhishletStripsBOM(t *testing.T) {
	cm := NewConfigManager()
	body := "\xef\xbb\xbf" + `{"name":"t","phish_domain":"t.local",` + baseHosts + `}`
	if err := cm.loadFromBytes([]byte(body)); err != nil {
		t.Fatalf("BOM should be tolerated: %v", err)
	}
	if cm.Get() == nil {
		t.Fatal("phishlet not loaded")
	}
}
