package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip86"

	"github.com/fiatjaf/pyramid/global"
	"github.com/fiatjaf/pyramid/pyramid"
)

// ipBlockMu guards the block list, its notes, and the public report publish.
var ipBlockMu sync.Mutex

func ipBlockMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ipBlockMu.Lock()
		blocked := slices.Clone(global.Settings.BlockedIPs)
		ipBlockMu.Unlock()
		if len(blocked) > 0 {
			if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
				if slices.Contains(blocked, strings.TrimSpace(strings.Split(ip, ",")[0])) {
					http.Error(w, "IP blocked", 403)
					return
				}
			}
			if ip := r.Header.Get("CF-Connecting-IP"); ip != "" {
				if slices.Contains(blocked, strings.TrimSpace(ip)) {
					http.Error(w, "IP blocked", 403)
					return
				}
			}
			if ip := r.RemoteAddr; ip != "" {
				// RemoteAddr is host:port, but blocked IPs are stored without a port
				if host, _, err := net.SplitHostPort(ip); err == nil {
					ip = host
				}
				if slices.Contains(blocked, ip) {
					http.Error(w, "IP blocked", 403)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func listBlockedIPsHandler(ctx context.Context) ([]nip86.IPReason, error) {
	author, ok := khatru.GetAuthed(ctx)
	if !ok {
		return nil, fmt.Errorf("not authenticated")
	}

	if !pyramid.IsRoot(author) {
		return nil, fmt.Errorf("unauthorized")
	}

	ipBlockMu.Lock()
	defer ipBlockMu.Unlock()

	var res []nip86.IPReason
	for _, ip := range global.Settings.BlockedIPs {
		reason := ""
		if global.Settings.BlockedIPMeta != nil {
			reason = global.Settings.BlockedIPMeta[ip].Reason
		}
		res = append(res, nip86.IPReason{IP: ip, Reason: reason})
	}
	return res, nil
}

func blockIPHandler(ctx context.Context, ip net.IP, reason string) error {
	author, ok := khatru.GetAuthed(ctx)
	if !ok {
		return fmt.Errorf("not authenticated")
	}

	if !pyramid.IsRoot(author) {
		return fmt.Errorf("unauthorized")
	}

	ipBlockMu.Lock()
	defer ipBlockMu.Unlock()

	addr := ip.String()
	if !slices.Contains(global.Settings.BlockedIPs, addr) {
		global.Settings.BlockedIPs = append(global.Settings.BlockedIPs, addr)
	}
	if global.Settings.BlockedIPMeta == nil {
		global.Settings.BlockedIPMeta = map[string]global.BlockedIPMeta{}
	}
	meta := global.Settings.BlockedIPMeta[addr]
	if meta.At == 0 {
		meta.At = time.Now().Unix()
	}
	meta.Reason = strings.TrimSpace(reason)
	global.Settings.BlockedIPMeta[addr] = meta
	if err := global.SaveUserSettings(); err != nil {
		return err
	}
	publishAbuseReports()
	return nil
}

func unblockIPHandler(ctx context.Context, ip net.IP, reason string) error {
	author, ok := khatru.GetAuthed(ctx)
	if !ok {
		return fmt.Errorf("not authenticated")
	}

	if !pyramid.IsRoot(author) {
		return fmt.Errorf("unauthorized")
	}

	ipBlockMu.Lock()
	defer ipBlockMu.Unlock()

	addr := ip.String()
	global.Settings.BlockedIPs = slices.DeleteFunc(global.Settings.BlockedIPs, func(s string) bool { return s == addr })
	delete(global.Settings.BlockedIPMeta, addr)
	if err := global.SaveUserSettings(); err != nil {
		return err
	}
	publishAbuseReports()
	return nil
}
