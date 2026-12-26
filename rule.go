package ghproxy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rumpl/ghproxy/internal/gate"
)

const (
	opQuery    = "query"
	opMutation = "mutation"
)

// Operation is one thing that a request does. A REST request is one; a GraphQL
// request can have many.
type Operation struct {
	// Verb is the method, or query or mutation. What is the path, or the name.
	Verb string `json:"verb"`
	What string `json:"what"`
	// About are the repositories, issues and pull requests it is about.
	About []Target `json:"about,omitempty"`
	// Changed is set when a rule changed what is sent.
	Changed bool `json:"changed,omitempty"`

	fields map[string]any
}

// Target is a repository, or an issue or pull request in it. Nothing in Repo
// means that it could not be found out.
type Target struct {
	Repo   string `json:"repo"`
	Number int    `json:"number,omitempty"`
}

func (o *Operation) reads() bool {
	return o.Verb == "GET" || o.Verb == "HEAD" || o.Verb == opQuery
}

// decide returns what the first rule says that fits, and that rule.
func (p policy) decide(c *gate.Client[policy], o *Operation) (gate.Verdict, *rule) {
	for i, r := range p.rules {
		if !r.fits(o) {
			continue
		}
		if r.action != gate.Deny && !c.Take(r.name, r.Limit, time.Now()) {
			return gate.Verdict{Action: gate.Deny, Rule: r.name, Message: "This was done too often. Try again later."}, nil
		}
		return gate.Verdict{Action: r.action, Rule: r.name, Message: r.Message}, &p.rules[i]
	}
	return gate.Verdict{Action: p.other}, nil
}

func (r rule) fits(o *Operation) bool {
	if !slices.ContainsFunc(r.about, func(m matcher) bool { return m.verb == o.Verb && m.what.Match(o.What) }) {
		return false
	}
	if !r.repos.Empty() && !r.all(o, func(t Target) bool { return r.repos.Match(t.Repo) }) {
		return false
	}
	if !r.numbers.Empty() && !r.all(o, func(t Target) bool { return t.Number != 0 && r.numbers.Match(fmt.Sprint(t.Number)) }) {
		return false
	}
	for field, globs := range r.body {
		if !slices.ContainsFunc(texts(o.fields, field), globs.Match) {
			return false
		}
	}
	for field, re := range r.text {
		if !slices.ContainsFunc(texts(o.fields, field), re.MatchString) {
			return false
		}
	}
	return len(r.Lacks) == 0 || slices.ContainsFunc(r.Lacks, func(f string) bool {
		return !slices.ContainsFunc(texts(o.fields, f), func(s string) bool { return strings.TrimSpace(s) != "" })
	})
}

// all checks what an operation is about. In doubt, a rule that allows does not
// fit and one that denies does.
func (r rule) all(o *Operation, fits func(Target) bool) bool {
	if r.action == gate.Deny {
		return slices.ContainsFunc(o.About, func(t Target) bool { return t.Repo == "" || fits(t) })
	}
	return len(o.About) > 0 && !slices.ContainsFunc(o.About, func(t Target) bool { return t.Repo == "" || !fits(t) })
}

// texts returns the values of a field. Lists have many, also on the way there.
func texts(v any, path string) []string {
	if list, ok := v.([]any); ok {
		var out []string
		for _, one := range list {
			out = append(out, texts(one, path)...)
		}
		return out
	}
	if path != "" {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		key, rest, _ := strings.Cut(path, ".")
		return texts(m[key], rest)
	}
	switch v := v.(type) {
	case nil:
		return nil
	case string:
		return []string{v}
	case json.Number, bool, int, float64:
		return []string{fmt.Sprint(v)}
	}
	data, _ := json.Marshal(v)
	return []string{string(data)}
}

// change does to the fields what the rule wants.
func (r rule) change(fields map[string]any) {
	for k, v := range r.Set {
		at(fields, k, func(m map[string]any, k string) { m[k] = v })
	}
	for _, k := range r.Remove {
		at(fields, k, func(m map[string]any, k string) { delete(m, k) })
	}
	for k, v := range r.Prepend {
		at(fields, k, func(m map[string]any, k string) { s, _ := m[k].(string); m[k] = v + s })
	}
	for k, v := range r.Append {
		at(fields, k, func(m map[string]any, k string) { s, _ := m[k].(string); m[k] = s + v })
	}
}

func at(m map[string]any, path string, do func(map[string]any, string)) {
	key, rest, deeper := strings.Cut(path, ".")
	if !deeper {
		do(m, key)
		return
	}
	next, ok := m[key].(map[string]any)
	if !ok {
		next = map[string]any{}
		m[key] = next
	}
	at(next, rest, do)
}
