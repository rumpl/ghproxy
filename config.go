package ghproxy

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/rumpl/ghproxy/internal/gate"
)

// These are shared with everything that uses the proxy as a library.
type (
	// Session lets one client in.
	Session = gate.Session
	// List is one or more strings.
	List = gate.List
	// Head is what all rules have in common.
	Head = gate.Head
	// Limit is how often a rule may be used.
	Limit = gate.Limit
	// Audit says where the audit log goes.
	Audit = gate.Audit
	// Credential says where the real login comes from.
	Credential = gate.Credential
	// Webhook asks somebody over HTTP.
	Webhook = gate.Webhook
	// Answer is what a person says to a question.
	Answer = gate.Answer
	// Duration is a time like 10m.
	Duration = gate.Duration
	// Size is a number of bytes like 10MB.
	Size = gate.Size
)

//go:embed groups.yaml
var groupsYAML []byte

// Config is everything that can be set.
type Config struct {
	// Listen is where the program serves the API, and Admin where sessions can
	// be opened. A library user serves the Proxy itself.
	Listen string `yaml:"listen"`
	Admin  Admin  `yaml:"admin"`
	// API and Uploads are the addresses of GitHub. A GitHub Enterprise Server
	// has https://HOST/api/v3, and GraphQL at https://HOST/api/graphql.
	API        string     `yaml:"api"`
	GraphQL    string     `yaml:"graphql"`
	Uploads    string     `yaml:"uploads"`
	Credential Credential `yaml:"credential"`
	// Groups are names for what can be done, besides the ones that are built in.
	Groups   map[string]List   `yaml:"groups"`
	Policies map[string]Policy `yaml:"policies"`
	// Clients are sessions that always exist.
	Clients []Client `yaml:"clients"`
	Ask     Webhook  `yaml:"ask"`
	Audit   Audit    `yaml:"audit"`
	// LogBodies puts what is written to GitHub into the audit log.
	LogBodies bool `yaml:"log_bodies"`
	// MaxBody is the largest request. The usual is 10MB. Uploads may have ten
	// times as much.
	MaxBody Size `yaml:"max_body"`
}

// Admin is where others open sessions.
type Admin struct {
	Listen string     `yaml:"listen"`
	Token  Credential `yaml:"token"`
}

// Client is a session with a token from the outside.
type Client struct {
	Session `yaml:",inline"`
	Token   Credential `yaml:"token"`
}

// Policy is a list of rules. The first one that fits decides.
type Policy struct {
	// Use puts the rules of other policies before its own.
	Use   List   `yaml:"use"`
	Rules []Rule `yaml:"rules"`
	// Else is for what no rule fits. The usual is deny.
	Else gate.Action `yaml:"else"`
	// Observe lets everything through, and logs what would have been decided.
	Observe bool `yaml:"observe"`
}

// Rule says what may be done: names of groups, "METHOD /path", "mutation:NAME"
// or "query:NAME". All conditions have to be true.
type Rule struct {
	Head `yaml:",inline"`
	// Repos are globs for owner/name, and Numbers those of issues and pull
	// requests. A rule that allows something needs all that a request is about
	// to fit, and one that denies needs only one.
	Repos   List `yaml:"repos"`
	Numbers List `yaml:"numbers"`
	// Body has globs for fields of what is sent, and Text regular expressions.
	// For GraphQL these are the fields of the input. A dot goes deeper.
	Body map[string]List   `yaml:"body"`
	Text map[string]string `yaml:"text"`
	// Lacks fits when one of these fields is missing or empty.
	Lacks List `yaml:"lacks"`

	// What is let through can be changed: Set gives fields a value, Remove takes
	// them out, and Prepend and Append add to texts.
	Set     map[string]any    `yaml:"set"`
	Remove  List              `yaml:"remove"`
	Prepend map[string]string `yaml:"prepend"`
	Append  map[string]string `yaml:"append"`
}

// Load reads a configuration.
func Load(r io.Reader) (*Config, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	c := &Config{}
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read the configuration: %w", err)
	}
	return c, c.Validate()
}

// LoadFile reads a configuration file. A ~ at the start of a path is the home.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Load(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if rest, ok := strings.CutPrefix(c.Audit.File, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		c.Audit.File = filepath.Join(home, rest)
	}
	return c, nil
}

// Validate finds mistakes, all at once.
func (c *Config) Validate() error {
	var errs []error
	for name, at := range map[string]string{"api": c.API, "graphql": c.GraphQL, "uploads": c.Uploads} {
		if u, err := url.Parse(at); at != "" && (err != nil || u.Host == "" || u.User != nil) {
			errs = append(errs, fmt.Errorf("%s: %q is not a URL without a login", name, at))
		}
	}
	groups, err := c.groups()
	if err != nil {
		errs = append(errs, err)
	}
	for name := range groups {
		if _, err := expand(groups, []string{name}, nil); err != nil {
			errs = append(errs, err)
		}
	}
	for name, p := range c.Policies {
		if p.Else != "" && p.Else != gate.Allow && p.Else != gate.Deny && p.Else != gate.Ask {
			errs = append(errs, fmt.Errorf("policy %s: else must be allow, deny or ask", name))
		}
		rules, err := c.rules(name, nil)
		if err != nil {
			errs = append(errs, err)
		}
		for i, r := range rules {
			// The variables are only known later.
			if _, err := compile(groups, r, i, nil); err != nil {
				errs = append(errs, fmt.Errorf("policy %s: %w", name, err))
			}
		}
	}
	for _, s := range c.Clients {
		if _, ok := c.Policies[s.Policy]; !ok {
			errs = append(errs, fmt.Errorf("client %s: there is no policy %q", s.Name, s.Policy))
		}
		if !s.Token.Set() {
			errs = append(errs, fmt.Errorf("client %s has no token", s.Name))
		}
	}
	return errors.Join(errs...)
}

func (c *Config) groups() (map[string]List, error) {
	all := map[string]List{}
	if err := yaml.Unmarshal(groupsYAML, &all); err != nil {
		return nil, err
	}
	maps.Copy(all, c.Groups)
	return all, nil
}

func (c *Config) rules(name string, seen []string) ([]Rule, error) {
	p, ok := c.Policies[name]
	if !ok {
		return nil, fmt.Errorf("there is no policy %q", name)
	}
	if slices.Contains(seen, name) {
		return nil, fmt.Errorf("policy %s uses itself", name)
	}
	var all []Rule
	for _, other := range p.Use {
		more, err := c.rules(other, append(seen, name))
		if err != nil {
			return nil, err
		}
		all = append(all, more...)
	}
	return append(all, p.Rules...), nil
}

// matcher is one thing that can be done: a method and paths, or the kind and
// name of a GraphQL operation.
type matcher struct {
	verb string
	what gate.Patterns
}

var verbs = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

// expand replaces the names of groups by what is in them.
func expand(groups map[string]List, about, seen []string) ([]matcher, error) {
	var out []matcher
	for _, a := range about {
		if members, ok := groups[a]; ok {
			if slices.Contains(seen, a) {
				return nil, fmt.Errorf("group %s has itself in it", a)
			}
			more, err := expand(groups, members, append(slices.Clone(seen), a))
			if err != nil {
				return nil, err
			}
			out = append(out, more...)
			continue
		}
		m := matcher{}
		what := ""
		if kind, name, ok := strings.Cut(a, ":"); ok && (kind == opQuery || kind == opMutation) && name != "" {
			m.verb, what = kind, name
		} else if verb, path, ok := strings.Cut(a, " "); ok && slices.Contains(verbs, verb) && strings.HasPrefix(path, "/") {
			m.verb, what = verb, path
		} else {
			return nil, fmt.Errorf("%q is no group, no METHOD /path, and no mutation:NAME or query:NAME", a)
		}
		var err error
		if m.what, err = gate.Compile([]string{what}, true); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// policy is a Policy with the variables of a session filled in.
type policy struct {
	rules   []rule
	other   gate.Action
	observe bool
}

type rule struct {
	Rule
	name    string
	action  gate.Action
	about   []matcher
	repos   gate.Patterns
	numbers gate.Patterns
	body    map[string]gate.Patterns
	text    map[string]*regexp.Regexp
}

func (c *Config) compile(name string, vars map[string]List) (policy, error) {
	if vars == nil {
		vars = map[string]List{}
	}
	rules, err := c.rules(name, nil)
	if err != nil {
		return policy{}, err
	}
	groups, err := c.groups()
	if err != nil {
		return policy{}, err
	}
	p := policy{other: c.Policies[name].Else, observe: c.Policies[name].Observe}
	if p.other == "" {
		p.other = gate.Deny
	}
	for i, r := range rules {
		one, err := compile(groups, r, i, vars)
		if err != nil {
			return p, fmt.Errorf("policy %s: %w", name, err)
		}
		p.rules = append(p.rules, one)
	}
	return p, nil
}

func compile(groups map[string]List, r Rule, i int, vars map[string]List) (rule, error) {
	out := rule{Rule: r, name: r.Name, body: map[string]gate.Patterns{}, text: map[string]*regexp.Regexp{}}
	if out.name == "" {
		out.name = fmt.Sprintf("%d", i+1)
	}
	wrong := func(err error) (rule, error) { return out, fmt.Errorf("rule %s: %w", out.name, err) }
	action, about, err := r.Action()
	if err != nil {
		return out, err
	}
	out.action = action
	if out.about, err = expand(groups, about, nil); err != nil {
		return wrong(err)
	}
	globs := func(from []string) (gate.Patterns, error) {
		if vars != nil {
			var err error
			if from, err = gate.Fill(from, vars); err != nil {
				return gate.Patterns{}, err
			}
		}
		return gate.Compile(from, true)
	}
	if out.repos, err = globs(r.Repos); err != nil {
		return wrong(err)
	}
	if out.numbers, err = globs(r.Numbers); err != nil {
		return wrong(err)
	}
	for field, from := range r.Body {
		if out.body[field], err = globs(from); err != nil {
			return wrong(err)
		}
	}
	for field, re := range r.Text {
		if out.text[field], err = regexp.Compile(re); err != nil {
			return wrong(err)
		}
	}
	if vars != nil {
		if out.Rule, err = fillChanges(r, vars); err != nil {
			return wrong(err)
		}
	}
	if out.changes() && out.action == gate.Deny {
		return wrong(errors.New("what is denied cannot be changed"))
	}
	return out, nil
}

// fillChanges puts variables into what a rule adds.
func fillChanges(r Rule, vars map[string]List) (Rule, error) {
	fill := func(s string) (string, error) {
		out, err := gate.Fill([]string{" " + s}, vars) // so that it stays one text
		if err != nil {
			return "", err
		}
		return out[0][1:], nil
	}
	var err error
	for _, m := range []*map[string]string{&r.Prepend, &r.Append} {
		*m = maps.Clone(*m)
		for k, v := range *m {
			if (*m)[k], err = fill(v); err != nil {
				return r, err
			}
		}
	}
	r.Set = maps.Clone(r.Set)
	for k, v := range r.Set {
		if s, ok := v.(string); ok {
			if r.Set[k], err = fill(s); err != nil {
				return r, err
			}
		}
	}
	return r, nil
}

func (r rule) changes() bool {
	return len(r.Set)+len(r.Remove)+len(r.Prepend)+len(r.Append) > 0
}
