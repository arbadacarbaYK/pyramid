# Forge adaptations (gittr / Nostr git)

**This repository is an adapted [fiatjaf/pyramid](https://github.com/fiatjaf/pyramid).**  
It is maintained for **Nostr git** workflows used by **[gittr](https://gittr.space)** and related clients — not as “stock Pyramid”.

| | |
|--|--|
| Upstream | Community **membership** relay (invite ladder). Great product; different default goal. |
| This fork / gittr deploy | **Open** relay + **GRASP** companion for Nostr-git clients. Not invite/paid write. |
| Live | **`wss://relay.gittr.space`** (also in gittr `NEXT_PUBLIC_NOSTR_RELAYS` / bridge relays) |
| Repo name | Kept as `pyramid` for upstream tracking; branding is README / GitHub About. |
| Platform map | See [README.md § Where this sits](./README.md#where-this-sits-platform-map) — this fork is the **`relay.gittr.space`** card next to `git.gittr.space` / `pages.gittr.space`. |

## “Members” — what that word means (and why we ignore it)

Upstream Pyramid only lets **invited members** publish to the main relay. That is the ladder/community model.

For gittr we **bypass** that with **`open_kinds_spec`**: every kind in that list can be published by **anyone**.  
Membership is **optional** — not the access model. **Private todos/discussions** stay **per-repo ACL on gittr**, not relay whitelist.

## Visibility vs junk

- **Want:** notes, discussions, issues/PRs, SSH keys, pages, apps, **follow lists**, **Cashu/nutzaps**, GRASP git traffic.
- Prefer a curated allow-list over “members only” if storage ever hurts — don’t block Cashu/NWC kinds we plan to use.

## NIPs & kinds (gittr workflows)

| Kind | Spec / origin | Purpose |
|------|---------------|---------|
| `0` / `1` / `3` / `5` / `6` / `7` | NIP-01/02/09/18/25 | Profile, notes, **follow/contact lists (kind 3)**, delete, repost, reactions |
| `50` / `51` / `52` | gittr-git-bridge / gittr | Permissions, legacy repo, **SSH keys** |
| `1111` / `30023` | NIP-22 / NIP-23 | Comments + discussion topics |
| `1337` | NIP-C0 | Code snippets |
| `1617`–`1621`, `1624`, `1630`–`1633` | NIP-34 | Patches, PRs, issues, cover, status |
| `1985` | NIP-32 | Labels |
| `3063` / `30063` / `32267` | NIP-82 / Zapstore | **App** asset / release / application announces |
| `7374` / `7375` / `7376` / `17375` | NIP-60 | **Cashu** quote / tokens / spend history / wallet |
| `9321` / `10019` | NIP-61 | **Nutzaps** + nutzap receive info |
| `23194` / `23195` | NIP-47 | **NWC** request/response (wallet connect) |
| `9735` | NIP-57 | Lightning zap receipts |
| `9806` | gittr | Bounties |
| `10011` | NIP-39 | External identities |
| `10018` | NIP-51 | **Followed git repos** list (repo follow list) |
| `10317` | NIP-34 | Preferred GRASP servers |
| `15128` / `35128` | NIP-5A | **Nostr Pages / nsite** manifests |
| `24242` | Blossom | Upload auth (pages) |
| `30301` / `30302` | draft [nips#1665](https://github.com/nostr-protocol/nips/pull/1665) (Kanbanstr NIP-100) | Kanban board + card. Optional repo `a` tag `30617:<owner>:<repo>`. No blobs. |
| `31984` | draft [NIP-1B](https://github.com/nostr-protocol/nips/pull/2548) | **Network abuse report.** When root blocks an IP (NIP-86), the relay publishes one addressable report per UTC day and label, signed by the relay key. The event lists the address block (`s`), a standard label (`l`), and an expiration. It does not say the address was blocked, and it does not copy free-text reasons. Unblocking publishes an empty replacement for that report. This is separate from the gittr Pages pubkey mute list (kind `10000`). Addresses stay on the server. `$DATA_PATH/settings.json` (`blocked_ips`) is the relay’s own enforced list and was empty. `$DATA_PATH/abuse-sources.json` is what gets published: fail2ban’s current bans, plus `$DATA_PATH/abuse-sources.extra.json` for bans that live elsewhere (the website nginx `/24` deny). A `rest` of `*` publishes the network block and does not refuse every address in it. Rate limits on a named crawler are not reports. All three files are gitignored. |
| `30617` / `30618` | NIP-34 | Repo announcement + state |
| `30078` | NIP-78 | gittr notification prefs (`d=gittr/notifications`) |

### Follow lists — yes

- **Kind `3`** — NIP-02 contact / people follow list (in open kinds).  
- **Kind `10018`** — followed **git repositories** (in open kinds).  

## Recommended production settings (open relay)

**Allowed kinds:** leave empty (defaults) **or** `all` if you want maximum community rerouting.

**Open kinds (anyone may publish)** — paste so it is **not** member-only  
(spaces after commas so the line wraps in GitHub README viewers):

```
0, 1, 3, 5, 6, 7, 50, 51, 52, 1111, 1337, 1617, 1618, 1619, 1621, 1624, 1630, 1631, 1632, 1633, 1985, 3063, 7374, 7375, 7376, 9321, 9735, 9806, 10002, 10011, 10018, 10019, 10050, 10166, 10317, 15128, 17375, 23194, 23195, 24242, 30023, 30063, 30078, 30166, 30301, 30302, 30617, 30618, 31984, 32267, 35128
```

Open kinds must also be **allowed**. Parser accepts spaces.

**Reading abuse reports.** The relay refuses an address on its own only for a serious label (password guessing, an exploit, a CVE, or a denial of service), never for a scan or a crawl, never for a whole network block, and never for a privacy-network exit. A report signed by this relay is enough. A report from anyone else counts only when their hex pubkey is in `abuse_trust_pubkeys`, and two different trusted authors name that same full address. The refusal lasts until the report expires, and never longer than 7 days. It is rebuilt from the reports, so a replaced or expired report lifts it. Optional `abuse_watch_relays` is where those trusted authors are read from, besides reports already stored here. Neither setting belongs in git.

**Limits (gittr forge):** set **`limits.max_indexable_tags` to `64`** (default upstream is `14`).  
NIP-65 kind `10002` relay lists and forge events with many `p`/`e` tags otherwise get `blocked: too many indexable tags`. Live change: edit `$DATA_PATH/settings.json` then `systemctl restart pyramid`, or Settings → limits in the relay UI as root.

**NIP-66 (nostr.watch):** add **`10166`** and **`30166`** to **open kinds**, and either rebuild with those kinds in `SupportedKindsDefault` or set **`allowed_kinds_spec`** to `+10166,+30166`. gittr’s on-box `gittr-relaymon.timer` publishes those events so monitors/nostr.watch can discover `wss://relay.gittr.space`.

**NIP-11 operator (nostr.watch “owner”):** set **`relay_operator_pubkey`** in `$DATA_PATH/settings.json` to the **platform** identity hex (not a human Amber key). That identity must publish kind **0** + kind **10002** with **platform env relays only**, and optionally kind **10317** GRASP hosts. Personal NIP-65 / Amber / NWC stay separate — never copy the operator list into `NEXT_PUBLIC_NOSTR_RELAYS`.

**GRASP:** **on** for this adaptation (see below).

## GRASP (recommended on)

This relay **should** run with **GRASP enabled**. It is a Nostr-git companion: clients (ngit, gittr, etc.) can use it as a `10317` / clone endpoint **and** as a normal event relay.

| | |
|--|--|
| What GRASP adds | HTTP git hosting for repos that have a **kind 30617** on **this** relay (`/grasp/…`) |
| What it does **not** do | Replace `git.gittr.space` (git-nostr-bridge / SSH). Both can coexist. |
| Does it hurt “catching” events? | **No for reads.** `REQ` / sync / stored notes, follows, SSH keys, Cashu, zaps still work. |
| Write-side nuance | With GRASP **on**, patches/issues/PRs (`1617`/`1618`/`1621`) and repo state (`30618`) must reference a **30617 already on this relay**. Status events (`1630`–`1633`) must reference an existing **1621 issue**, **1618 PR**, or **1617 patch** on this relay — not only PRs/patches. Publish the repo announce here first (open kinds include `30617`). Orphaned git events without a local announce are rejected — that is intentional integrity, not spam filtering. |
| GRASP **off** | This fork skips that strict check so the box can be events-only; git HTTP hosting is disabled. |

gittr’s primary bare-repo/SSH path remains **`git.gittr.space`**. Enabling GRASP here helps **interop** (other clients that speak GRASP) and discovery — it does not stop the relay from storing general Nostr traffic.

## Point gittr at this relay

Already live: **`wss://relay.gittr.space`**

Wire into:

- `NEXT_PUBLIC_NOSTR_RELAYS` / `RELAYS`
- bridge `git-nostr-bridge.json` → `relays`
- Settings → SSH Keys fallback list  

## Install / build

```bash
curl -s https://raw.githubusercontent.com/arbadacarbaYK/pyramid/master/easy.sh | bash
```

That installs **this** fork (clone + Tailwind `static/styles.css` + `go build` with CGO). Override with `PYRAMID_REPO_URL` / `PYRAMID_REPO_REF` if needed.

**Dashboard CSS:** `static/styles.css` is gitignored and **embedded at compile time**. The HTML is a Tailwind app (`/static/styles.css`). If you skip the Tailwind step, `https://relay.gittr.space/static/styles.css` 404s and the page looks like unstyled 1990s HTML (pyramid photo + default browser links). `easy.sh` now refuses that build. Manual builds: `npm install && npx tailwindcss -i base.css -o static/styles.css` (or `just build`) **before** `go build`. Docker already runs Tailwind.

Behind nginx (gittr production style): `HOST=127.0.0.1` `PORT=3334`, proxy `https`/`wss` to that port (including `/static/`), set domain `relay.gittr.space`, paste open kinds, enable GRASP in settings.
