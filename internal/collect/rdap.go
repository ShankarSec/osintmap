package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"osintmap/internal/model"
)

// RDAP looks up registration data through the rdap.org redirector, which
// forwards to the authoritative registry (the modern, free WHOIS).
type RDAP struct{ Base string }

type rdapEntity struct {
	Roles      []string     `json:"roles"`
	VcardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

func (e rdapEntity) fn() string {
	if len(e.VcardArray) < 2 {
		return ""
	}
	props, ok := e.VcardArray[1].([]any)
	if !ok {
		return ""
	}
	for _, p := range props {
		arr, ok := p.([]any)
		if ok && len(arr) >= 4 && arr[0] == "fn" {
			if s, ok := arr[3].(string); ok {
				return s
			}
		}
	}
	return ""
}

func findRegistrar(ents []rdapEntity) string {
	for _, e := range ents {
		for _, r := range e.Roles {
			if r == "registrar" {
				if n := e.fn(); n != "" {
					return n
				}
			}
		}
		if n := findRegistrar(e.Entities); n != "" {
			return n
		}
	}
	return ""
}

func (r RDAP) Lookup(ctx context.Context, h *HTTP, domain string) (*model.RDAP, string, error) {
	u := baseOr(r.Base, "https://rdap.org/domain") + "/" + url.PathEscape(domain)
	body, id, err := h.GetOpts(ctx, "rdap", u, Opts{Validate: validateJSONObject})
	if err != nil {
		return nil, id, err
	}
	var resp struct {
		Status []string `json:"status"`
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Nameservers []struct {
			Name string `json:"ldhName"`
		} `json:"nameservers"`
		Entities []rdapEntity `json:"entities"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, id, fmt.Errorf("rdap: unexpected response: %v", err)
	}
	out := &model.RDAP{Status: resp.Status, Registrar: findRegistrar(resp.Entities)}
	for _, e := range resp.Events {
		t := parseTime(e.Date)
		if t.IsZero() {
			continue
		}
		tt := t
		switch strings.ToLower(e.Action) {
		case "registration":
			out.Created = &tt
		case "expiration":
			out.Expires = &tt
		case "last changed":
			out.Updated = &tt
		}
	}
	for _, n := range resp.Nameservers {
		if n.Name != "" {
			out.Nameservers = append(out.Nameservers, strings.ToLower(n.Name))
		}
	}
	sort.Strings(out.Nameservers)
	return out, id, nil
}
