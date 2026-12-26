package ghproxy

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
)

// GraphQL names things by ids that do not say where they belong, and so do some
// REST paths. The rules are about repositories, so GitHub has to be asked.

//go:embed resolve.graphql
var resolveQuery string

const maxKnown = 10000

// resolver finds out what an id stands for, and remembers it.
type resolver struct {
	mu    sync.Mutex
	known map[string]found
}

type found struct {
	target Target
	person bool // or a team. It belongs to no repository.
}

func (s *resolver) get(id string) (found, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.known[id]
	return f, ok
}

func (s *resolver) put(id string, f found) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known == nil || len(s.known) > maxKnown {
		s.known = map[string]found{}
	}
	s.known[id] = f
}

type place struct {
	Name string `json:"nameWithOwner"`
}

type numbered struct {
	Number     int    `json:"number"`
	Repository *place `json:"repository"`
}

type node struct {
	Type       string    `json:"__typename"`
	Name       string    `json:"nameWithOwner"`
	Number     int       `json:"number"`
	Repository *place    `json:"repository"`
	Pull       *numbered `json:"pullRequest"`
	Issue      *numbered `json:"issue"`
	Discussion *numbered `json:"discussion"`
}

func (n node) found() found {
	if slices.Contains([]string{"User", "Bot", "Mannequin", "Organization", "Team"}, n.Type) {
		return found{person: true}
	}
	t := Target{Repo: n.Name, Number: n.Number}
	if n.Repository != nil {
		t.Repo = n.Repository.Name
	}
	for _, in := range []*numbered{n.Pull, n.Issue, n.Discussion} {
		if in == nil {
			continue
		}
		if t.Number = in.Number; t.Repo == "" && in.Repository != nil {
			t.Repo = in.Repository.Name
		}
	}
	return found{target: t}
}

// targets returns what ids stand for. What cannot be found has no repository.
func (p *Proxy) targets(ctx context.Context, ids []string) ([]Target, error) {
	var missing []string
	for _, id := range ids {
		if _, ok := p.ids.get(id); !ok {
			missing = append(missing, id)
		}
	}
	for some := range slices.Chunk(missing, 100) {
		body, err := json.Marshal(map[string]any{"query": resolveQuery, "variables": map[string]any{"ids": some}})
		if err != nil {
			return nil, err
		}
		var answer struct {
			Data struct {
				Nodes []*node `json:"nodes"`
			} `json:"data"`
		}
		if err := p.lookup(ctx, http.MethodPost, p.graphql, body, &answer); err != nil {
			return nil, err
		}
		for i, n := range answer.Data.Nodes {
			if n != nil && i < len(some) {
				p.ids.put(some[i], n.found())
			}
		}
	}
	var out []Target
	for _, id := range ids {
		if f, _ := p.ids.get(id); !f.person {
			out = append(out, f.target)
		}
	}
	return out, nil
}

// repository returns the name of the one with a number.
func (p *Proxy) repository(ctx context.Context, number string) (string, error) {
	key := "repositories/" + number
	if f, ok := p.ids.get(key); ok {
		return f.target.Repo, nil
	}
	var answer struct {
		Name string `json:"full_name"`
	}
	if err := p.lookup(ctx, http.MethodGet, p.api+"/"+key, nil, &answer); err != nil {
		return "", err
	}
	p.ids.put(key, found{target: Target{Repo: answer.Name}})
	return answer.Name, nil
}

func (p *Proxy) lookup(ctx context.Context, method, at string, body []byte, v any) error {
	res, err := p.send(ctx, method, at, http.Header{"Content-Type": {"application/json"}}, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("find out what this is about: %s", res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 10<<20)).Decode(v)
}
