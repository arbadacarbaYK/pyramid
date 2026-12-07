package main

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"

	"github.com/fiatjaf/pyramid/global"
)

const (
	abuseAutoBlockMax = 64
	abuseAutoBlockCap = 7 * 24 * time.Hour
)

// abuseDeniedUntil is a temporary refusal rebuilt from reports. It is not
// the operator block list and it is not written to disk.
var (
	abuseDenyMu      sync.RWMutex
	abuseDeniedUntil = map[string]time.Time{}
)

type abuseSighting struct {
	Author  string
	IP      string
	Until   time.Time
	Serious bool
}

func abuseRequestDenied(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	abuseDenyMu.RLock()
	until, ok := abuseDeniedUntil[parsed.String()]
	abuseDenyMu.RUnlock()
	return ok && time.Now().Before(until)
}

func abuseLabelIsSerious(value, namespace string) bool {
	switch namespace {
	case "cve", "ghsa":
		return true
	}
	base := value
	if dot := strings.Index(value, "."); dot > 0 {
		base = value[:dot]
	}
	switch base {
	case "T1110", "T1190", "T1499":
		return true
	default:
		return false
	}
}

func joinAbuseSource(block, rest string) (net.IP, bool) {
	if rest == "" || rest == "*" {
		return nil, false
	}
	ip := net.ParseIP(block + rest)
	if ip == nil || !ip.IsGlobalUnicast() {
		return nil, false
	}
	if ip.Equal(net.ParseIP("192.0.0.8")) || ip.Equal(net.ParseIP("100:0:0:1::")) {
		return nil, false
	}
	return ip, true
}

func sightingsFromReport(evt nostr.Event, now time.Time) []abuseSighting {
	var exp time.Time
	serious := false
	var sources []abuseSighting
	for _, tag := range evt.Tags {
		if len(tag) < 2 {
			continue
		}
		switch tag[0] {
		case "expiration":
			sec, err := strconv.ParseInt(tag[1], 10, 64)
			if err != nil {
				continue
			}
			exp = time.Unix(sec, 0)
		case "l":
			ns := ""
			if len(tag) >= 3 {
				ns = tag[2]
			}
			if abuseLabelIsSerious(tag[1], ns) {
				serious = true
			}
		case "s":
			if len(tag) < 3 || (len(tag) >= 4 && tag[3] != "") {
				continue
			}
			ip, ok := joinAbuseSource(tag[1], tag[2])
			if !ok {
				continue
			}
			sources = append(sources, abuseSighting{IP: ip.String()})
		}
	}
	if exp.IsZero() || !exp.After(now) || !serious || len(sources) == 0 {
		return nil
	}
	author := strings.ToLower(evt.PubKey.Hex())
	for i := range sources {
		sources[i].Author = author
		sources[i].Until = exp
		sources[i].Serious = true
	}
	return sources
}

// decideAbuseRefusals picks addresses to refuse for a while.
// Our own report is enough. Anyone else must be on the trust list, and the
// same full address must be named by two different trusted authors.
// Scans, crawls, privacy-network exits, and partial blocks are ignored.
func decideAbuseRefusals(sightings []abuseSighting, self string, trusted map[string]bool, own map[string]bool, now time.Time) map[string]time.Time {
	type acc struct {
		self    bool
		authors map[string]time.Time
	}
	byIP := map[string]*acc{}
	self = strings.ToLower(self)
	for _, s := range sightings {
		if !s.Serious || !s.Until.After(now) || own[s.IP] {
			continue
		}
		author := strings.ToLower(s.Author)
		isSelf := author == self && self != ""
		if !isSelf && !trusted[author] {
			continue
		}
		a := byIP[s.IP]
		if a == nil {
			a = &acc{authors: map[string]time.Time{}}
			byIP[s.IP] = a
		}
		if isSelf {
			a.self = true
		}
		if prev, ok := a.authors[author]; !ok || s.Until.Before(prev) {
			a.authors[author] = s.Until
		}
	}

	var picks []abusePick
	capAt := now.Add(abuseAutoBlockCap)
	for ip, a := range byIP {
		if !a.self && len(a.authors) < 2 {
			continue
		}
		until := capAt
		for _, exp := range a.authors {
			if exp.Before(until) {
				until = exp
			}
		}
		if !until.After(now) {
			continue
		}
		picks = append(picks, abusePick{ip: ip, until: until, n: len(a.authors)})
	}
	slicesSortPicks(picks)
	if len(picks) > abuseAutoBlockMax {
		picks = picks[:abuseAutoBlockMax]
	}
	out := make(map[string]time.Time, len(picks))
	for _, p := range picks {
		out[p.ip] = p.until
	}
	return out
}

type abusePick struct {
	ip    string
	until time.Time
	n     int
}

func slicesSortPicks(picks []abusePick) {
	// more authors first, then the refusal that ends sooner
	for i := 1; i < len(picks); i++ {
		j := i
		for j > 0 {
			a, b := picks[j-1], picks[j]
			if a.n > b.n || (a.n == b.n && !a.until.After(b.until)) {
				break
			}
			picks[j-1], picks[j] = picks[j], picks[j-1]
			j--
		}
	}
}

func ownInterfaceIPs() map[string]bool {
	own := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return own
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil {
			own[ip.String()] = true
		}
	}
	return own
}

func refreshAbuseRefusals() {
	if global.IL.Main == nil {
		return
	}
	now := time.Now()
	var sightings []abuseSighting
	filter := nostr.Filter{Kinds: []nostr.Kind{KindNetworkAbuseReport}, Limit: 500}
	for evt := range global.IL.Main.QueryEvents(filter, 500) {
		sightings = append(sightings, sightingsFromReport(evt, now)...)
	}
	self := strings.ToLower(global.Settings.RelayInternalSecretKey.Public().Hex())
	trusted := map[string]bool{}
	var authors []nostr.PubKey
	for _, raw := range global.Settings.AbuseTrustPubkeys {
		pk, err := nostr.PubKeyFromHex(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		trusted[strings.ToLower(pk.Hex())] = true
		authors = append(authors, pk)
	}
	if len(global.Settings.AbuseWatchRelays) > 0 && len(authors) > 0 {
		sightings = append(sightings, fetchAbuseSightings(global.Settings.AbuseWatchRelays, authors, now)...)
	}
	next := decideAbuseRefusals(sightings, self, trusted, ownInterfaceIPs(), now)
	abuseDenyMu.Lock()
	abuseDeniedUntil = next
	abuseDenyMu.Unlock()
	if len(next) > 0 {
		log.Info().Int("addresses", len(next)).Msg("temporary refusal from trusted abuse reports")
	}
}

func fetchAbuseSightings(relays []string, authors []nostr.PubKey, now time.Time) []abuseSighting {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	pool := nostr.NewPool()
	var urls []string
	for _, raw := range relays {
		raw = strings.TrimSpace(raw)
		if raw != "" {
			urls = append(urls, raw)
		}
	}
	if len(urls) == 0 {
		return nil
	}
	ch := pool.FetchMany(ctx, urls, nostr.Filter{
		Kinds:   []nostr.Kind{KindNetworkAbuseReport},
		Authors: authors,
		Limit:   500,
	}, nostr.SubscriptionOptions{})
	var out []abuseSighting
	for relEvt := range ch {
		out = append(out, sightingsFromReport(relEvt.Event, now)...)
	}
	return out
}

func startAbuseWatch() {
	go func() {
		refreshAbuseRefusals()
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			refreshAbuseRefusals()
		}
	}()
}
