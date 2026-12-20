package proxy

import "testing"

// A local test capture arrives from a private address. It has no location of
// its own, so the box's own public location stands in and the victim still
// lands on the map. The labels stay Local/Test Network so botguard never
// mistakes the test box for a datacenter.
func TestFetchGeoLocalUsesSelfLocation(t *testing.T) {
	orig := selfGeoFn
	defer func() { selfGeoFn = orig; selfGeoAt = selfGeoAt.Add(-selfGeoTTL * 2) }()
	selfGeoFn = func() geoInfo {
		return geoInfo{Country: "The Netherlands", CountryCode: "NL", City: "Naaldwijk", ISP: "WorldStream B.V.", Lat: 51.9968, Lon: 4.2057}
	}
	selfGeoAt = selfGeoAt.Add(-selfGeoTTL * 2)

	g := fetchGeo("192.168.0.171:51663")
	if g.Lat != 51.9968 || g.Lon != 4.2057 {
		t.Fatalf("local capture has no coordinates: %+v", g)
	}
	if g.Country != "Local" || g.CountryCode != "LO" || g.City != "Test Network" || g.ISP != "Local network" {
		t.Fatalf("local labels changed: %+v", g)
	}
}

// The self lookup is cached: one call per TTL, not one per local capture.
func TestSelfGeoIsCached(t *testing.T) {
	orig := selfGeoFn
	defer func() { selfGeoFn = orig; selfGeoAt = selfGeoAt.Add(-selfGeoTTL * 2) }()
	calls := 0
	selfGeoFn = func() geoInfo {
		calls++
		return geoInfo{Lat: 1, Lon: 2}
	}
	selfGeoAt = selfGeoAt.Add(-selfGeoTTL * 2)

	for i := 0; i < 5; i++ {
		selfGeo()
	}
	if calls != 1 {
		t.Fatalf("self lookup ran %d times, want 1", calls)
	}
}
