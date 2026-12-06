package panel

import (
	"context"
	"errors"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
	"net/http"
	"slices"
	"strings"
)

type networkModule struct{ s *Server }

func (m networkModule) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/datacenter", m.s.networkSummary)
	mux.HandleFunc("GET /subscription/network/{axis}/{group}/{token}/{file}", m.s.networkExport)
}
func (s *Server) networkURL(axis, group, file string) string {
	return s.origin + "/subscription/network/" + axis + "/" + group + "/" + s.store.digest("network-export-v1", axis+"\x00"+group+"\x00"+file) + "/" + file
}

type networkGroup struct {
	networkclass.Group
	OldestObserved    int64              `json:"oldest_observed_at,omitempty"`
	NewestObserved    int64              `json:"newest_observed_at,omitempty"`
	Raw               int                `json:"raw_count"`
	HistoricalPending int                `json:"historical_pending"`
	RoutePending      int                `json:"route_pending"`
	RouteInsufficient int                `json:"route_insufficient"`
	RouteFailures     map[string]int     `json:"route_failures,omitempty"`
	Inventory         int                `json:"inventory_count"`
	Coverage          ConversionCoverage `json:"coverage"`
	NativeReady       int                `json:"native_ready"`
	XrayReady         int                `json:"xray_ready"`
	AllURL            string             `json:"all_url"`
	NativeURL         string             `json:"native_url"`
	NativeSingleURL   string             `json:"native_single_url"`
	ReceivedURL       string             `json:"received_url"`
	Ready             int                `json:"ready_count"`
	RawURL            string             `json:"raw_url"`
	SingleURL         string             `json:"single_url"`
}

func (g *networkGroup) addCurrent(n networkEntry, now int64) {
	g.Inventory++
	g.Coverage.Add(n.Conversion, now)
	// The service categories replace the generally healthy entry in the
	// publication partition. Attempt counters keep the true connection result.
	switch n.routeStatus {
	case "pending":
		g.Coverage.Ready--
		g.RoutePending++
	case "insufficient":
		g.Coverage.Ready--
		g.RouteInsufficient++
	default:
		if n.Healthy(now) {
			g.Raw++
			g.Ready++
			if n.Engine == "sing-box" {
				g.NativeReady++
			} else {
				g.XrayReady++
			}
		}
	}
}

// Accumulate each identity only into its own groups. The returned order and
// signing scopes follow the registry, including groups with no current members.
func (s *Server) networkGroups(axis string, registry []networkclass.Group, entries []networkEntry, now int64) []networkGroup {
	groups := make([]networkGroup, 0, len(registry))
	indices := make(map[string]int, len(registry))
	for _, g := range registry {
		if !networkclass.ValidGroup(axis, g.ID) {
			continue
		}
		indices[g.ID] = len(groups)
		groups = append(groups, networkGroup{Group: g, RawURL: s.networkURL(axis, g.ID, "raw.txt"), SingleURL: s.networkURL(axis, g.ID, "next.json"), AllURL: s.networkURL(axis, g.ID, "configs.json"), NativeURL: s.networkURL(axis, g.ID, "native.jsonl"), NativeSingleURL: s.networkURL(axis, g.ID, "native-next.json"), ReceivedURL: s.networkURL(axis, g.ID, "received.txt")})
	}
	for i := range entries {
		n := &entries[i]
		add := func(id string) {
			index, ok := indices[id]
			if !ok {
				return
			}
			g := &groups[index]
			g.addCurrent(*n, now)
			if axis != "cdn" && len(n.routeFailures) > 0 {
				if g.RouteFailures == nil {
					g.RouteFailures = make(map[string]int)
				}
				for _, key := range n.routeFailures {
					g.RouteFailures[key]++
				}
			}
			if (axis == "datacenter" || id == "ipv6-exit") && n.Healthy(now) && n.Tested > 0 {
				if g.OldestObserved == 0 || n.Tested < g.OldestObserved {
					g.OldestObserved = n.Tested
				}
				if n.Tested > g.NewestObserved {
					g.NewestObserved = n.Tested
				}
			}
		}
		switch axis {
		case "datacenter":
			for j, id := range n.ExitLabels {
				if !slices.Contains(n.ExitLabels[:j], id) {
					add(id)
				}
			}
			for j, id := range n.HistoricalExitLabels {
				if idx, ok := indices[id]; ok && !slices.Contains(n.ExitLabels, id) && !slices.Contains(n.HistoricalExitLabels[:j], id) {
					groups[idx].HistoricalPending++
				}
			}
		case "cdn":
			add(n.CDN)
		case "address":
			if n.LiteralIPv6 {
				add("ipv6")
			}
			if n.ExitIPv6 {
				add("ipv6-exit")
			}
		}
	}
	return groups
}

func (s *Server) networkSummary(w http.ResponseWriter, r *http.Request) {
	ctx, done, e := s.store.readSnapshot(r.Context())
	if e != nil {
		failure(w, e)
		return
	}
	defer done()
	entries, e := s.store.networkEntries(ctx, s.store.read(ctx), "", "")
	if e != nil {
		failure(w, e)
		return
	}
	now := readStamp(ctx)
	datacenters := s.networkGroups("datacenter", networkclass.Datacenters, entries, now)
	cdns := s.networkGroups("cdn", networkclass.CDNs, entries, now)
	addresses := s.networkGroups("address", []networkclass.Group{networkclass.IPv6, {ID: "ipv6-exit", Name: "IPv6 — خروجی واقعی تونل"}}, entries, now)
	exitSummary := map[string]int{"verified": 0, "multi": 0, "unknown": 0, "pending": 0}
	pending := 0
	var inputCoverage ConversionCoverage
	pendingReasons := make(map[string]int)
	for _, n := range entries {
		inputCoverage.Add(n.Conversion, readStamp(ctx))
		if n.ExitStatus == "pending" {
			pendingReasons[n.exitPendingReason]++
		}
		if _, ok := exitSummary[n.ExitStatus]; ok {
			exitSummary[n.ExitStatus]++
		} else {
			exitSummary["pending"]++
		}
		if n.Reason == "pending_or_expired" {
			pending++
		}
	}
	feeds := map[string]map[string]int64{}
	activeFeedKeys := map[string]map[string]int64{}
	// Read all inventory clocks with one query, including empty/missing providers.
	for _, feed := range networkclass.AllFeeds() {
		clock := map[string]int64{"expires": 0, "refresh": 0}
		feeds[feed.ID] = clock
		activeFeedKeys[networkclass.InventoryCacheKey(feed.ID)] = clock
	}
	rows, err := s.store.read(ctx).QueryContext(ctx, "SELECT key,expires,refresh FROM network_cache WHERE key GLOB 'feed/*'")
	if err != nil {
		failure(w, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var expires, refresh int64
		if err := rows.Scan(&key, &expires, &refresh); err != nil {
			failure(w, err)
			return
		}
		if clock := activeFeedKeys[key]; clock != nil {
			clock["expires"] = expires
			clock["refresh"] = refresh
		}
	}
	if err := rows.Err(); err != nil {
		failure(w, err)
		return
	}
	ingress, err := networkIngressCoverage(ctx, s.store.read(ctx))
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, map[string]any{"datacenters": datacenters, "cdns": cdns, "ipv6": addresses[0], "ipv6_exit": addresses[1], "total": len(entries), "pending": pending, "ingress_coverage": ingress, "input_coverage": inputCoverage, "exit_summary": exitSummary, "exit_pending_reasons": pendingReasons, "network_version": networkclass.ExitVersion, "feeds": feeds, "now": now})
}
func (s *Server) networkExport(w http.ResponseWriter, r *http.Request) {
	axis, group, file := r.PathValue("axis"), r.PathValue("group"), r.PathValue("file")
	if !networkclass.ValidGroup(axis, group) || !networkExportFile(file) || !equal(r.PathValue("token"), s.store.digest("network-export-v1", axis+"\x00"+group+"\x00"+file)) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("X-Network-Axis", axis)
	w.Header().Set("X-Network-Group", group)
	if r.Method == http.MethodHead {
		w.WriteHeader(200)
		return
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Sec-Purpose")+" "+r.Header.Get("Purpose")), "prefetch") {
		w.WriteHeader(204)
		return
	}
	if file == "raw.txt" || file == "received.txt" {
		s.networkRaw(w, r, axis, group)
		return
	}
	q := r.URL.Query()
	q.Set("network_axis", axis)
	q.Set("network_group", group)
	q.Set("healthy", "1")
	q.Set("engine", "xray")
	if file == "native.jsonl" || file == "native-next.json" {
		q.Set("engine", "sing-box")
	}
	if file == "next.json" || file == "native-next.json" {
		q.Set("single", "1")
	} else {
		q.Del("single")
	}
	copy := r.Clone(r.Context())
	url := *r.URL
	url.RawQuery = q.Encode()
	copy.URL = &url
	s.preparedExport(w, copy)
}

// Both selections are ordered by canonical ID. Arrivals may join a later
// download, but each captured raw and tested candidate must remain eligible.
func networkSnapshotCurrent(before, current []networkEntry) bool {
	next := 0
	for _, n := range current {
		if next == len(before) {
			return true
		}
		captured := before[next]
		if n.ID != captured.ID {
			continue
		}
		if n.Hash != captured.Hash || n.CandidateHash != captured.CandidateHash || n.ExportCountry != captured.ExportCountry {
			return false
		}
		next++
	}
	return next == len(before)
}

func (s *Server) networkRaw(w http.ResponseWriter, r *http.Request, axis, group string) {
	s.verifiedRaw(w, r, rawScope{axis: axis, group: group})
}

// Network rotations have their own tables and locks; global and per-source
// rounds are not touched. Membership is checked again after vault I/O.
func (s *Store) prepareNetwork(ctx context.Context, axis, group string) (*rotatingConfig, error) {
	return s.prepareExportRound(ctx, axis+"/"+group, s.networkRoundEntries(axis, group))
}

type exportRound struct {
	entries func(context.Context, readQuerier) ([]networkEntry, error)
	key     func(Conversion) string
}

func (s *Store) networkRoundEntries(axis, group string) exportRound {
	return exportRound{
		entries: func(ctx context.Context, q readQuerier) ([]networkEntry, error) {
			return s.networkEntries(ctx, q, axis, group)
		},
		key: func(c Conversion) string { return c.CandidateHash },
	}
}

func (s *Store) prepareExportRound(ctx context.Context, scope string, group exportRound) (*rotatingConfig, error) {
	tx, e := s.outputTransaction(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "INSERT INTO network_rotation_state(scope) VALUES(?) ON CONFLICT DO NOTHING", scope); e != nil {
		return nil, e
	}
	entries, e := group.entries(ctx, tx)
	if e != nil {
		return nil, e
	}
	available := map[string]Conversion{}
	ordered := []Conversion{}
	for _, n := range entries {
		if n.Available {
			if _, ok := available[group.key(n.Conversion)]; !ok {
				available[group.key(n.Conversion)] = n.Conversion
				ordered = append(ordered, n.Conversion)
			}
		}
	}
	var cycle int64
	if e = tx.QueryRowContext(ctx, "SELECT cycle FROM network_rotation_state WHERE scope=?", scope).Scan(&cycle); e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, "SELECT candidate_hash FROM network_rotation_queue WHERE scope=? ORDER BY position", scope)
	if e != nil {
		return nil, e
	}
	queue := []string{}
	for rows.Next() {
		var hash string
		if e = rows.Scan(&hash); e != nil {
			rows.Close()
			return nil, e
		}
		queue = append(queue, hash)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	for _, hash := range queue {
		if c, ok := available[hash]; ok {
			return &rotatingConfig{Conversion: c, Scope: scope, Cycle: cycle}, tx.Commit()
		}
		if _, e = tx.ExecContext(ctx, "DELETE FROM network_rotation_queue WHERE scope=? AND candidate_hash=?", scope, hash); e != nil {
			return nil, e
		}
	}
	if len(ordered) == 0 {
		return nil, tx.Commit()
	}
	if _, e = tx.ExecContext(ctx, "UPDATE network_rotation_state SET cycle=cycle+1 WHERE scope=?", scope); e != nil {
		return nil, e
	}
	for i, c := range ordered {
		if _, e = tx.ExecContext(ctx, "INSERT INTO network_rotation_queue VALUES(?,?,?)", scope, i, group.key(c)); e != nil {
			return nil, e
		}
	}
	return &rotatingConfig{Conversion: ordered[0], Scope: scope, Cycle: cycle + 1}, tx.Commit()
}
func (s *Store) claimNetwork(ctx context.Context, axis, group string, item *rotatingConfig) (bool, error) {
	return s.claimExportRound(ctx, item, s.networkRoundEntries(axis, group))
}

func (s *Store) claimExportRound(ctx context.Context, item *rotatingConfig, group exportRound) (bool, error) {
	tx, e := s.outputTransaction(ctx)
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "UPDATE network_rotation_state SET cycle=cycle WHERE scope=?", item.Scope); e != nil {
		return false, e
	}
	var cycle int64
	var next string
	e = tx.QueryRowContext(ctx, `SELECT cycle,coalesce((SELECT candidate_hash FROM network_rotation_queue WHERE scope=? ORDER BY position LIMIT 1),'') FROM network_rotation_state WHERE scope=?`, item.Scope, item.Scope).Scan(&cycle, &next)
	if e != nil {
		return false, e
	}
	if cycle != item.Cycle || next != group.key(item.Conversion) {
		return false, nil
	}
	entries, e := group.entries(ctx, tx)
	if e != nil {
		return false, e
	}
	valid := false
	for _, n := range entries {
		if n.ID == item.Conversion.ID && n.Hash == item.Conversion.Hash && n.Available && n.CandidateHash == item.Conversion.CandidateHash {
			valid = true
			break
		}
	}
	if !valid {
		return false, nil
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM network_rotation_queue WHERE scope=? AND candidate_hash=?", item.Scope, next); e != nil {
		return false, e
	}
	return true, tx.Commit()
}
func (s *Store) nextExportRound(ctx context.Context, scope string, group exportRound, readCandidate func(context.Context, Conversion) ([]byte, error)) (*rotatingConfig, error) {
	unlock, e := s.lockRotation(ctx, scope)
	if e != nil {
		return nil, e
	}
	defer unlock()
	for attempts := 0; attempts < 64; attempts++ {
		item, e := s.prepareExportRound(ctx, scope, group)
		if e != nil || item == nil {
			return nil, e
		}
		item.Bytes, e = readCandidate(ctx, item.Conversion)
		if errors.Is(e, ErrConflict) {
			continue
		}
		if e != nil {
			return nil, e
		}
		claimed, e := s.claimExportRound(ctx, item, group)
		if e != nil {
			return nil, e
		}
		if claimed {
			return item, nil
		}
	}
	return nil, errors.New("group changed repeatedly")
}

func networkExportFile(file string) bool {
	switch file {
	case "raw.txt", "received.txt", "next.json", "configs.json", "native.jsonl", "native-next.json":
		return true
	}
	return false
}
func healthyNetworkEntries(entries []networkEntry, now int64) []networkEntry {
	out := []networkEntry{}
	for _, n := range entries {
		if n.Healthy(now) {
			out = append(out, n)
		}
	}
	return out
}
