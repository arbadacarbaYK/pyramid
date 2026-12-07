package main

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/stretchr/testify/require"
)

func TestSplitAbuseSource(t *testing.T) {
	block, rest, ok := splitAbuseSource("203.0.113.7")
	require.True(t, ok)
	require.Equal(t, "203.0.113.", block)
	require.Equal(t, "7", rest)

	block, rest, ok = splitAbuseSource("2001:db8:5:17::a3")
	require.True(t, ok)
	require.Equal(t, "2001:db8:5:17:", block)
	require.Equal(t, "0:0:0:a3", rest)

	block, rest, ok = splitAbuseSource("::ffff:203.0.113.7")
	require.True(t, ok)
	require.Equal(t, "203.0.113.", block)
	require.Equal(t, "7", rest)

	_, _, ok = splitAbuseSource("not-an-ip")
	require.False(t, ok)
}

func TestClassifyAbuseReasonHidesFreeText(t *testing.T) {
	key, labels := classifyAbuseReason("scanner mentioned relay.gittr.space")
	require.Equal(t, "T1595", key)
	require.Equal(t, [][2]string{{"T1595", "org.mitre.attack"}}, labels)

	key, labels = classifyAbuseReason("cve-2021-41773")
	require.Equal(t, "CVE-2021-41773", key)
	require.Equal(t, [][2]string{{"CVE-2021-41773", "cve"}, {"T1190", "org.mitre.attack"}}, labels)

	key, labels = classifyAbuseReason("T1595.002")
	require.Equal(t, "T1595.002", key)
	require.Equal(t, [][2]string{{"T1595.002", "org.mitre.attack"}, {"T1595", "org.mitre.attack"}}, labels)
}

func TestBuildAbuseReports(t *testing.T) {
	at := time.Date(2026, 12, 7, 15, 4, 0, 0, time.UTC).Unix()
	drafts, next := buildAbuseReports([]abuseSource{
		{IP: "203.0.113.7", Reason: "", At: at},
		{IP: "198.51.100.23", Reason: "CVE-2021-41773", At: at},
		{IP: "not-an-ip", Reason: "", At: at},
	}, []string{"stale-report"})

	require.Equal(t, []string{
		abuseReportD("CVE-2021-41773", "2026-12-07"),
		abuseReportD("T1595", "2026-12-07"),
	}, next)

	byD := map[string]abuseDraft{}
	for _, d := range drafts {
		byD[d.D] = d
	}
	scan := byD[abuseReportD("T1595", "2026-12-07")]
	require.False(t, scan.Empty)
	require.Equal(t, []string{"s", "203.0.113.", "7"}, []string(scan.Tags[1]))
	flat := ""
	for _, tg := range scan.Tags {
		flat += strings.Join(tg, " ") + "\n"
	}
	require.NotContains(t, flat, "gittr")
	require.NotContains(t, flat, "blocked")

	first := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC).Unix()
	last := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC).Unix()
	require.Contains(t, scan.Tags, nostr.Tag{"observed", strconv.FormatInt(first, 10), strconv.FormatInt(last, 10)})
	require.Contains(t, scan.Tags, nostr.Tag{"expiration", strconv.FormatInt(last+int64(abuseReportTTL/time.Second), 10)})

	empty := byD["stale-report"]
	require.True(t, empty.Empty)
	require.Equal(t, 1, len(empty.Tags))

	ssh, _ := buildAbuseReports([]abuseSource{{
		IP: "203.0.113.9", Reason: "T1110", App: "cpe:/a:openbsd:openssh", At: at,
	}}, nil)
	require.Equal(t, []string{"w", "cpe:/a:openbsd:openssh"}, []string(ssh[0].Tags[2]))
	require.NotContains(t, abuseReportD("T1110", "2026-12-07"), ssh[0].D)

	netw, _ := buildAbuseReports([]abuseSource{{
		Block: "203.0.113.", Rest: "*", Reason: "T1595.003",
		App: "space.gittr", Ops: []string{"/.env", "/.git/config"}, At: at,
	}}, nil)
	require.Equal(t, []string{"s", "203.0.113.", "*"}, []string(netw[0].Tags[1]))
	require.Equal(t, []string{"w", "space.gittr"}, []string(netw[0].Tags[2]))
	require.Contains(t, netw[0].Tags, nostr.Tag{"o", "/.env", "GET"})
	require.Contains(t, netw[0].Tags, nostr.Tag{"l", "T1595", "org.mitre.attack"})
}

func TestDecideAbuseRefusalsIsNotBlind(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	later := now.Add(30 * 24 * time.Hour)
	self := "aa"
	trusted := map[string]bool{"bb": true, "cc": true}
	own := map[string]bool{"203.0.113.1": true}

	out := decideAbuseRefusals([]abuseSighting{
		{Author: self, IP: "203.0.113.9", Until: later, Serious: true},
		{Author: self, IP: "203.0.113.1", Until: later, Serious: true},
		{Author: "bb", IP: "198.51.100.8", Until: later, Serious: true},
		{Author: "stranger", IP: "198.51.100.9", Until: later, Serious: true},
		{Author: self, IP: "198.51.100.4", Until: later, Serious: false},
	}, self, trusted, own, now)
	require.Contains(t, out, "203.0.113.9")
	require.NotContains(t, out, "203.0.113.1")
	require.NotContains(t, out, "198.51.100.8")
	require.NotContains(t, out, "198.51.100.9")
	require.NotContains(t, out, "198.51.100.4")
	require.True(t, out["203.0.113.9"].Equal(now.Add(abuseAutoBlockCap)))

	out = decideAbuseRefusals([]abuseSighting{
		{Author: "bb", IP: "198.51.100.8", Until: later, Serious: true},
		{Author: "cc", IP: "198.51.100.8", Until: now.Add(48 * time.Hour), Serious: true},
	}, self, trusted, own, now)
	require.True(t, out["198.51.100.8"].Equal(now.Add(48*time.Hour)))

	_, ok := joinAbuseSource("203.0.113.", "*")
	require.False(t, ok)
	_, ok = joinAbuseSource("192.0.0.", "8")
	require.False(t, ok)
}
