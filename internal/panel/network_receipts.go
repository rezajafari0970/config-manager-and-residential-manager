package panel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
)

// A compact projection of the service and exit checks for this exact measurement.
// Ownership, expiry and the current result are checked on every read.
type networkReceipt struct {
	raw, candidate                    string
	tested                            int64
	verifiedCode, measured, qualified bool
	failures                          []string
	witness, observations             string
	exitRows                          []networkclass.ExitObservation
}

type networkReceiptCache struct {
	mu                sync.RWMutex
	entries, previous map[[32]byte]networkReceipt
}

func (c *networkReceiptCache) fromBytes(metadata []byte) networkReceipt {
	key := sha256.Sum256(metadata)
	c.mu.RLock()
	receipt, found := c.entries[key]
	if !found {
		receipt, found = c.previous[key]
	}
	c.mu.RUnlock()
	if found {
		return receipt
	}
	receipt = parseNetworkReceipt(metadata)
	c.mu.Lock()
	if c.entries == nil || len(c.entries) >= 4096 {
		c.previous = c.entries
		c.entries = make(map[[32]byte]networkReceipt)
	}
	c.entries[key] = receipt
	c.mu.Unlock()
	return receipt
}

func parseNetworkReceipt(metadata []byte) networkReceipt {
	// Country exports accept older measurement metadata without a service code.
	// Keep the service decision separate while sharing the immutable witnesses.
	type exitEvidence struct {
		Raw       string            `json:"raw_sha256"`
		Candidate string            `json:"candidate_sha256"`
		Runtime   string            `json:"runtime_sha256"`
		Pipeline  string            `json:"pipeline"`
		Tested    int64             `json:"tested"`
		Checks    map[string]string `json:"checks"`
	}
	var e struct {
		exitEvidence
		Code string `json:"code"`
	}
	err := json.Unmarshal(metadata, &e)
	if err != nil {
		// Historically the country reader ignored the optional code entirely.
		// A malformed code must still fail service validation.
		e.exitEvidence = exitEvidence{}
		if json.Unmarshal(metadata, &e.exitEvidence) != nil {
			return networkReceipt{}
		}
	}
	if e.Candidate != e.Runtime || e.Pipeline != convert.Version {
		return networkReceipt{}
	}
	receipt := networkReceipt{raw: e.Raw, candidate: e.Candidate, tested: e.Tested, verifiedCode: err == nil && e.Code == "https_payload_verified"}
	checks := e.Checks
	if checks["network_exit_version"] == networkclass.ExitVersion {
		switch checks["network_exit_status"] {
		case "insufficient":
			receipt.witness = "insufficient"
		case "observed":
			if observations, ok := networkclass.ParseExitChecks(checks); ok {
				receipt.exitRows = observations
				encoded, err := json.Marshal(observations)
				if err != nil {
					return receipt
				}
				receipt.observations = string(encoded)
				receipt.witness = "observed"
			}
		}
	}
	if !receipt.verifiedCode || checks["network_route_version"] != "v32" {
		return receipt
	}
	complete := true
	for _, service := range []string{"instagram", "telegram", "google", "twitter"} {
		status := checks["network_route_"+service]
		if (status != "passed" && status != "failed") || checks["network_detail_"+service] == "" {
			complete = false
		}
		if status == "failed" {
			receipt.failures = append(receipt.failures, service)
		}
	}
	for _, transfer := range []string{"cf_down", "cf_up", "ls_down", "ls_up"} {
		count := checks["network_bytes_"+transfer]
		if (count != "0" && count != "1048576") || checks["network_transfer_"+transfer] == "" {
			complete = false
		}
	}
	if checks["network_bytes_cf_up"] == "1048576" && !strings.HasSuffix(checks["network_transfer_cf_up"], "-ack") {
		complete = false
	}
	down := checks["network_bytes_cf_down"] == "1048576" || checks["network_bytes_ls_down"] == "1048576"
	up := checks["network_bytes_cf_up"] == "1048576" || checks["network_bytes_ls_up"] == "1048576"
	if !down || !up || !probe.VerifiedPayload(checks) {
		receipt.failures = append(receipt.failures, "transfer")
	}
	receipt.measured = complete
	receipt.qualified = complete && len(receipt.failures) == 0
	return receipt
}

func (s *Store) networkReceipts(ctx context.Context, q readQuerier, hashesJSON string) (map[string]networkReceipt, error) {
	now := readStamp(ctx)
	rows, err := q.QueryContext(ctx, `SELECT r.hash,r.candidate_hash,r.tested,r.valid_until,e.metadata
 FROM conversion_results r JOIN conversion_evidence e ON e.hash=r.hash
 WHERE r.hash IN (SELECT value FROM json_each(?)) AND r.version=? AND r.core='passed'
 AND r.connection='passed' AND r.code='https_payload_verified' AND r.candidate_hash=r.runtime_hash
 AND r.valid_until>? AND r.tested>0 AND r.tested<=?
 AND r.tested>=coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='network-reset-epoch'),0)`, hashesJSON, convert.Version, now, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	receipts := make(map[string]networkReceipt)
	for rows.Next() {
		var raw, candidate string
		var tested, until int64
		var metadata []byte
		if err := rows.Scan(&raw, &candidate, &tested, &until, &metadata); err != nil {
			return nil, err
		}
		proof := s.networkProofs.fromBytes(metadata)
		if proof.verifiedCode && proof.raw == raw && proof.candidate == candidate && proof.tested >= tested && proof.tested <= now && proof.tested < until {
			receipts[raw] = proof
		}
	}
	return receipts, rows.Err()
}
