package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"fiatjaf.com/nostr"

	"github.com/fiatjaf/pyramid/global"
)

// KindNetworkAbuseReport is draft NIP-1B (nostr-protocol/nips#2548).
const KindNetworkAbuseReport nostr.Kind = 31984

const abuseReportTTL = 90 * 24 * time.Hour

var (
	cvePattern    = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	ghsaPattern   = regexp.MustCompile(`^GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$`)
	attackPattern = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
)

type abuseSource struct {
	IP     string
	Reason string
	App    string
	Block  string
	Rest   string
	Ops    []string
	At     int64
}

type abuseDraft struct {
	D     string
	Tags  nostr.Tags
	Empty bool
}

// splitAbuseSource splits an address the way NIP-1B indexes it:
// IPv4 keeps the /24 in the first value, IPv6 the /64.
func splitAbuseSource(raw string) (block, rest string, ok bool) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return "", "", false
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.", v4[0], v4[1], v4[2]), strconv.Itoa(int(v4[3])), true
	}
	groups := make([]string, 8)
	for i := 0; i < 8; i++ {
		g := uint16(ip[i*2])<<8 | uint16(ip[i*2+1])
		groups[i] = strconv.FormatUint(uint64(g), 16)
	}
	return strings.Join(groups[:4], ":") + ":", strings.Join(groups[4:], ":"), true
}

// classifyAbuseReason maps an operator reason onto a public label.
// Free text is not returned: it can name this server.
func classifyAbuseReason(reason string) (key string, labels [][2]string) {
	r := strings.TrimSpace(reason)
	upper := strings.ToUpper(r)
	switch {
	case cvePattern.MatchString(upper):
		return upper, [][2]string{{upper, "cve"}, {"T1190", "org.mitre.attack"}}
	case ghsaPattern.MatchString(upper):
		return upper, [][2]string{{upper, "ghsa"}, {"T1190", "org.mitre.attack"}}
	case attackPattern.MatchString(upper):
		labels = [][2]string{{upper, "org.mitre.attack"}}
		if dot := strings.Index(upper, "."); dot > 0 {
			labels = append(labels, [2]string{upper[:dot], "org.mitre.attack"})
		}
		return upper, labels
	case strings.EqualFold(r, "crawl"):
		return "crawl", [][2]string{{"crawl", "nip-1b"}}
	default:
		return "T1595", [][2]string{{"T1595", "org.mitre.attack"}}
	}
}

func abuseReportD(groupKey, day string) string {
	sum := sha256.Sum256([]byte("31984\n" + groupKey + "\n" + day))
	return hex.EncodeToString(sum[:6])
}

func cleanAbuseApp(app string) string {
	app = strings.TrimSpace(app)
	if strings.HasPrefix(app, "cpe:/") && !strings.ContainsAny(app, " \t\r\n") {
		return app
	}
	// Reversed project domain, as the draft allows when CPE has no name.
	if regexp.MustCompile(`^[a-z0-9]+(?:[.-][a-z0-9]+)+$`).MatchString(app) {
		return app
	}
	return ""
}

func cleanAbuseOp(op string) string {
	op = strings.TrimSpace(op)
	if len(op) == 0 || len(op) > 512 || strings.ContainsAny(op, " \t\r\n") {
		return ""
	}
	if !strings.HasPrefix(op, "/") {
		return ""
	}
	return op
}

func utcDay(unix int64) string {
	return time.Unix(unix, 0).UTC().Format("2006-01-02")
}

// buildAbuseReports groups sources into one addressable report per UTC day
// and label. previousIDs that are no longer needed become empty replacements
// so readers drop those sources. The drafts do not say that anyone was blocked.
func buildAbuseReports(sources []abuseSource, previousIDs []string) (drafts []abuseDraft, nextIDs []string) {
	type group struct {
		key    string
		day    string
		app    string
		labels [][2]string
		parts  [][2]string
		ops    []string
		first  int64
		last   int64
	}
	order := []string{}
	groups := map[string]*group{}
	for _, src := range sources {
		key, labels := classifyAbuseReason(src.Reason)
		app := cleanAbuseApp(src.App)
		block, rest := strings.TrimSpace(src.Block), src.Rest
		if block == "" {
			var ok bool
			block, rest, ok = splitAbuseSource(src.IP)
			if !ok {
				continue
			}
		}
		if rest == "" {
			rest = "*"
		}
		if src.At <= 0 || strings.ContainsAny(block, " \t\r\n") {
			continue
		}
		day := utcDay(src.At)
		id := key + "\n" + app + "\n" + day
		g := groups[id]
		if g == nil {
			g = &group{key: key, day: day, app: app, labels: labels, first: src.At, last: src.At}
			groups[id] = g
			order = append(order, id)
		}
		part := [2]string{block, rest}
		if !slices.Contains(g.parts, part) {
			g.parts = append(g.parts, part)
		}
		for _, op := range src.Ops {
			if cleaned := cleanAbuseOp(op); cleaned != "" && !slices.Contains(g.ops, cleaned) && len(g.ops) < 8 {
				g.ops = append(g.ops, cleaned)
			}
		}
		if src.At < g.first {
			g.first = src.At
		}
		if src.At > g.last {
			g.last = src.At
		}
	}

	seen := map[string]bool{}
	for _, id := range order {
		g := groups[id]
		slices.SortFunc(g.parts, func(a, b [2]string) int {
			if a[0] != b[0] {
				return strings.Compare(a[0], b[0])
			}
			return strings.Compare(a[1], b[1])
		})
		dKey := g.key
		if g.app != "" {
			dKey = g.key + "\n" + g.app
		}
		d := abuseReportD(dKey, g.day)
		seen[d] = true
		nextIDs = append(nextIDs, d)
		tags := nostr.Tags{{"d", d}}
		for _, part := range g.parts {
			tags = append(tags, nostr.Tag{"s", part[0], part[1]})
		}
		if g.app != "" {
			tags = append(tags, nostr.Tag{"w", g.app})
		}
		for _, op := range g.ops {
			tags = append(tags, nostr.Tag{"o", op, "GET"})
		}
		namespaces := []string{}
		for _, label := range g.labels {
			tags = append(tags, nostr.Tag{"l", label[0], label[1]})
			if !slices.Contains(namespaces, label[1]) {
				namespaces = append(namespaces, label[1])
			}
		}
		for _, ns := range namespaces {
			tags = append(tags, nostr.Tag{"L", ns})
		}
		star := false
		for _, part := range g.parts {
			if part[1] == "*" {
				star = true
			}
		}
		if !star {
			tags = append(tags, nostr.Tag{"count", strconv.Itoa(len(g.parts))})
		}
		first := time.Unix(g.first, 0).UTC().Truncate(24 * time.Hour)
		last := time.Unix(g.last, 0).UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
		tags = append(tags,
			nostr.Tag{"observed", strconv.FormatInt(first.Unix(), 10), strconv.FormatInt(last.Unix(), 10)},
			nostr.Tag{"expiration", strconv.FormatInt(last.Add(abuseReportTTL).Unix(), 10)},
		)
		drafts = append(drafts, abuseDraft{D: d, Tags: tags})
	}

	for _, prev := range previousIDs {
		if prev == "" || seen[prev] {
			continue
		}
		seen[prev] = true
		drafts = append(drafts, abuseDraft{
			D:     prev,
			Empty: true,
			Tags:  nostr.Tags{{"d", prev}},
		})
	}
	slices.Sort(nextIDs)
	return drafts, nextIDs
}

// readAbuseSourceFile reads one gitignored server file. Publishing a source
// does not by itself refuse the address.
func readAbuseSourceFile(path string) []abuseSource {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Error().Err(err).Msg("abuse sources unreadable")
		}
		return nil
	}
	var rows []struct {
		IP     string   `json:"ip"`
		Reason string   `json:"reason"`
		App    string   `json:"app"`
		Block  string   `json:"block"`
		Rest   string   `json:"rest"`
		Ops    []string `json:"ops"`
		At     int64    `json:"at"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		log.Error().Err(err).Str("file", path).Msg("abuse sources are not a list")
		return nil
	}
	out := make([]abuseSource, 0, len(rows))
	for _, row := range rows {
		out = append(out, abuseSource{
			IP: row.IP, Reason: row.Reason, App: row.App,
			Block: row.Block, Rest: row.Rest, Ops: row.Ops, At: row.At,
		})
	}
	return out
}

func loadAbuseSources() []abuseSource {
	dir := global.S.DataPath
	out := readAbuseSourceFile(filepath.Join(dir, "abuse-sources.json"))
	out = append(out, readAbuseSourceFile(filepath.Join(dir, "abuse-sources.extra.json"))...)
	return out
}

func publishAbuseReports() {
	if relay == nil || global.IL.Main == nil {
		return
	}
	if global.Settings.BlockedIPMeta == nil && len(global.Settings.BlockedIPs) > 0 {
		global.Settings.BlockedIPMeta = map[string]global.BlockedIPMeta{}
	}
	// Addresses blocked before reports existed have no timestamp. Stamp them
	// once, as first-seen today, so the public report has a day.
	now := time.Now().Unix()
	stamped := false
	for _, ip := range global.Settings.BlockedIPs {
		meta := global.Settings.BlockedIPMeta[ip]
		if meta.At == 0 {
			meta.At = now
			global.Settings.BlockedIPMeta[ip] = meta
			stamped = true
		}
	}
	if stamped {
		if err := global.SaveUserSettings(); err != nil {
			log.Error().Err(err).Msg("failed to stamp blocked address times")
			return
		}
	}
	var sources []abuseSource
	for _, ip := range global.Settings.BlockedIPs {
		meta := global.Settings.BlockedIPMeta[ip]
		sources = append(sources, abuseSource{IP: ip, Reason: meta.Reason, At: meta.At})
	}
	sources = append(sources, loadAbuseSources()...)
	drafts, nextIDs := buildAbuseReports(sources, global.Settings.AbuseReportIDs)
	if len(drafts) == 0 {
		return
	}
	secret := global.Settings.RelayInternalSecretKey
	pub := secret.Public()
	for _, draft := range drafts {
		evt := nostr.Event{
			Kind:      KindNetworkAbuseReport,
			PubKey:    pub,
			CreatedAt: nostr.Now(),
			Content:   "",
			Tags:      draft.Tags,
		}
		if err := evt.Sign(secret); err != nil {
			log.Error().Err(err).Str("d", draft.D).Msg("abuse report sign failed")
			return
		}
		if _, err := global.IL.Main.ReplaceEvent(evt); err != nil {
			log.Error().Err(err).Str("d", draft.D).Msg("abuse report store failed")
			return
		}
		global.IL.System.ReplaceEvent(evt)
		relay.BroadcastEvent(evt)
		if draft.Empty {
			log.Info().Str("d", draft.D).Msg("cleared network abuse report")
		} else {
			n := 0
			for _, tag := range draft.Tags {
				if len(tag) > 0 && tag[0] == "s" {
					n++
				}
			}
			log.Info().Str("d", draft.D).Int("sources", n).Msg("published network abuse report")
		}
	}
	global.Settings.AbuseReportIDs = nextIDs
	if err := global.SaveUserSettings(); err != nil {
		log.Error().Err(err).Msg("failed to remember abuse report ids")
	}
}
