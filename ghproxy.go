// Package ghproxy is the API of GitHub with somebody else's login behind it. It
// understands what a request does, REST or GraphQL, decides by rules whether it
// may, and writes down all of it.
package ghproxy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rumpl/ghproxy/internal/gate"
)

// Event is a line of the audit log.
type Event struct {
	gate.Entry
	Method     string       `json:"method"`
	Path       string       `json:"path"`
	Operations []*Operation `json:"operations,omitempty"`
	// Body is only there when the configuration wants it.
	Body json.RawMessage `json:"body,omitempty"`
	// Replied is set when the client got an answer that is not from GitHub, which
	// knows nothing about the request.
	Replied bool `json:"replied,omitempty"`
}

// Question is what somebody has to decide: whether to send a request. Perform
// can send it later.
type Question struct {
	Event
	Query string          `json:"query,omitempty"` // of the URL
	Send  json.RawMessage `json:"send,omitempty"`  // the body, as it would be sent
	Vars  map[string]List `json:"vars,omitempty"`
}

// Options are what only a program that uses the proxy as a library can set.
type Options struct {
	// Ask decides instead of the webhook.
	Ask func(context.Context, Question) (Answer, error)
	// Audit gets every event, besides the log.
	Audit  func(Event) error
	Stdout io.Writer
	Client *http.Client
}

// Proxy is an http.Handler that speaks like api.github.com.
type Proxy struct {
	cfg      *Config
	opts     Options
	sessions gate.Sessions[policy]
	key      *gate.Keychain
	log      *gate.Log
	http     *http.Client
	ids      resolver

	api, graphql, uploads string
}

// New returns a proxy. Close it to end its audit log.
func New(ctx context.Context, cfg *Config, opts Options) (*Proxy, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	p := &Proxy{cfg: cfg, opts: opts, key: gate.NewKeychain(cfg.Credential), http: &http.Client{}}
	if opts.Client != nil {
		p.http = new(*opts.Client)
	}
	// Logs and downloads are somewhere else, where the login does not go. What
	// changes something is never sent to another address than was decided about.
	p.http.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.Method != http.MethodGet && req.Method != http.MethodHead {
			return http.ErrUseLastResponse
		}
		if req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme {
			req.Header.Del("Authorization")
		}
		return nil
	}
	p.api = strings.TrimSuffix(cmp.Or(cfg.API, "https://api.github.com"), "/")
	p.graphql = cmp.Or(cfg.GraphQL, p.api+"/graphql")
	p.uploads = strings.TrimSuffix(cmp.Or(cfg.Uploads, "https://uploads.github.com"), "/")
	for _, c := range cfg.Clients {
		token, err := c.Token.Lookup(ctx)
		if err != nil {
			return nil, fmt.Errorf("client %s: %w", c.Name, err)
		}
		if _, err := p.open(c.Session, token); err != nil {
			return nil, fmt.Errorf("client %s: %w", c.Name, err)
		}
	}
	var hook func(any) error
	if opts.Audit != nil {
		hook = func(e any) error { return opts.Audit(e.(Event)) }
	}
	var err error
	p.log, err = gate.OpenLog(cfg.Audit, opts.Stdout, hook)
	return p, err
}

// Close ends the audit log.
func (p *Proxy) Close() error { return p.log.Close() }

// Open lets a client in and returns its token.
func (p *Proxy) Open(s Session) (string, error) { return p.open(s, "") }

// OpenWith lets a client in with rules of its own, which can use the policies of
// the configuration.
func (p *Proxy) OpenWith(s Session, own Policy) (string, error) { return p.openWith(s, own, "") }

// OpenToken is OpenWith for a token that exists, like that of another proxy.
func (p *Proxy) OpenToken(s Session, own Policy, token string) error {
	_, err := p.openWith(s, own, token)
	return err
}

func (p *Proxy) openWith(s Session, own Policy, token string) (string, error) {
	cfg := *p.cfg
	cfg.Policies = maps.Clone(cfg.Policies)
	if cfg.Policies == nil {
		cfg.Policies = map[string]Policy{}
	}
	const name = "of the session"
	cfg.Policies[name] = own
	rules, err := cfg.compile(name, s.Vars)
	if err != nil {
		return "", err
	}
	return p.sessions.Open(s, rules, token)
}

func (p *Proxy) open(s Session, token string) (string, error) {
	rules, err := p.cfg.compile(s.Policy, s.Vars)
	if err != nil {
		return "", err
	}
	return p.sessions.Open(s, rules, token)
}

// CloseSession ends a session.
func (p *Proxy) CloseSession(token string) { p.sessions.Close(token) }

// AdminHandler opens and closes sessions over HTTP, for who has the token.
func (p *Proxy) AdminHandler(token string) http.Handler {
	return gate.Admin{Token: token, Open: p.Open, Close: p.CloseSession}
}

// request is one request on its way through.
type request struct {
	*Proxy
	client *gate.Client[policy]
	event  Event
	began  time.Time
	w      http.ResponseWriter
	r      *http.Request
	path   string // as it was sent, without what comes before the API
	body   []byte
	stream io.Reader // instead of body, for uploads
	upload bool
	reads  bool
}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client := p.sessions.Find(gate.TokenOf(r), time.Now())
	if client == nil {
		answer(w, http.StatusUnauthorized, "Your token is wrong or has expired.")
		return
	}
	q := &request{Proxy: p, client: client, began: time.Now(), w: w, r: r, path: r.URL.EscapedPath()}
	q.event = Event{Method: r.Method, Entry: gate.Entry{ID: rand.Text()[:12], Client: client.Name, Session: client.ID, Labels: client.Labels, Policy: client.Session.Policy}}
	parts, err := q.route()
	if err != nil {
		q.wrong(err)
		return
	}
	q.event.Path = "/" + strings.Join(parts, "/")
	if err := q.read(); err != nil {
		q.wrong(err)
		return
	}
	if len(parts) == 1 && strings.EqualFold(parts[0], "graphql") && !q.upload {
		q.graph()
		return
	}
	q.rest(parts)
}

// route finds out which API is meant and splits the path. The parts are what the
// rules see, so nothing may be in them that GitHub could understand differently.
func (q *request) route() ([]string, error) {
	host := q.r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	switch {
	case strings.EqualFold(host, hostOf(q.uploads)) && hostOf(q.uploads) != hostOf(q.api):
		q.upload = true
	case strings.HasSuffix(strings.ToLower(host), "github.com") && !strings.EqualFold(host, hostOf(q.api)):
		return nil, fmt.Errorf("%s is not served here, only the API", host)
	}
	for before, after := range map[string]string{"/api/v3": "", "/api/graphql": "/graphql", "/api/uploads": ""} {
		if rest, ok := strings.CutPrefix(q.path, before); ok && (rest == "" || rest[0] == '/') {
			q.path, q.upload = after+rest, q.upload || before == "/api/uploads"
			break
		}
	}
	q.path = strings.TrimSuffix(q.path, "/")
	var parts []string
	for part := range strings.SplitSeq(strings.TrimPrefix(q.path, "/"), "/") {
		plain, err := url.PathUnescape(part)
		if err != nil || plain == "." || plain == ".." || plain == "" && q.path != "" || strings.ContainsAny(plain, "\x00\\") {
			return nil, errors.New("this path is not clear")
		}
		parts = append(parts, plain)
	}
	if q.r.URL.Query().Has("_method") {
		return nil, errors.New("send the method that you mean")
	}
	return parts, nil
}

func hostOf(at string) string {
	u, err := url.Parse(at)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// read takes in the body. It is written anew from what the rules have seen, so
// that there are no two ways to read it.
func (q *request) read() error {
	limit := cmp.Or(int64(q.cfg.MaxBody), 10<<20)
	if q.r.Method == http.MethodGet || q.r.Method == http.MethodHead {
		return nil
	}
	if !slices.Contains(verbs, q.r.Method) {
		return errors.New("this method is not supported")
	}
	if q.upload {
		if q.r.ContentLength < 0 || q.r.ContentLength > 10*limit {
			return errors.New("this upload is too large, or does not say how large it is")
		}
		q.stream = q.r.Body
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(q.r.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return errors.New("this request is too large")
	}
	q.event.In = int64(len(data))
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	var v any
	if err := decode(data, &v); err != nil {
		return fmt.Errorf("the body has to be JSON: %w", err)
	}
	if m, ok := v.(map[string]any); ok && m["_method"] != nil {
		return errors.New("send the method that you mean")
	}
	q.body, err = json.Marshal(v)
	return err
}

// rest decides about a request to the REST API.
func (q *request) rest(parts []string) {
	o := &Operation{Verb: q.r.Method, What: q.event.Path, fields: map[string]any{}}
	switch {
	case len(parts) >= 3 && strings.EqualFold(parts[0], "repos"):
		t := Target{Repo: parts[1] + "/" + parts[2]}
		if len(parts) > 4 && (strings.EqualFold(parts[3], "issues") || strings.EqualFold(parts[3], "pulls")) {
			t.Number, _ = strconv.Atoi(parts[4])
		}
		o.About = []Target{t}
	case len(parts) >= 2 && strings.EqualFold(parts[0], "repositories"):
		name, err := q.repository(q.r.Context(), url.PathEscape(parts[1]))
		if err != nil {
			q.fail(err)
			return
		}
		// The rules know it by its name.
		o.About = []Target{{Repo: name}}
		o.What = "/repos/" + name + strings.TrimSuffix("/"+strings.Join(parts[2:], "/"), "/")
	}
	var body any
	if len(q.body) > 0 {
		if err := decode(q.body, &body); err != nil {
			q.fail(err)
			return
		}
		if m, ok := body.(map[string]any); ok {
			o.fields = m
		}
	}
	q.reads = o.reads()
	q.event.Operations = []*Operation{o}
	verdict, r := q.client.Policy.decide(q.client, o)
	if r != nil && r.changes() && verdict.Action != gate.Deny && !q.client.Policy.observe {
		if _, list := body.([]any); list || q.upload || q.reads {
			verdict = gate.Verdict{Action: gate.Deny, Rule: r.name, Message: "A rule wants to change this request, and it has no fields."}
		} else {
			r.change(o.fields)
			o.Changed = true
			var err error
			if q.body, err = json.Marshal(o.fields); err != nil {
				q.fail(err)
				return
			}
		}
	}
	if q.settle(verdict) {
		base := q.api
		if q.upload {
			base = q.uploads
		}
		q.pass(base + q.path)
	}
}

// graph decides about a request to the GraphQL API. When one operation is
// refused, all are.
func (q *request) graph() {
	if q.r.Method != http.MethodPost {
		q.wrong(errors.New("GraphQL needs a POST"))
		return
	}
	g, err := parseGraphQL(q.body)
	if err != nil {
		q.wrong(err)
		return
	}
	q.reads = true
	verdict, rank := gate.Verdict{}, map[gate.Action]int{"": 0, gate.Allow: 1, gate.Ask: 2, gate.Deny: 3}
	for _, r := range g.roots {
		q.event.Operations = append(q.event.Operations, r.op)
		q.reads = q.reads && r.op.reads()
		ids, plain := r.ids()
		more, err := q.targets(q.r.Context(), ids)
		if err != nil {
			q.fail(err)
			return
		}
		r.op.About = append(plain, more...)
	}
	for _, r := range g.roots {
		v, rule := q.client.Policy.decide(q.client, r.op)
		if rule != nil && rule.changes() && v.Action != gate.Deny && !q.client.Policy.observe {
			rule.change(r.op.fields)
			r.op.Changed = true
			if err := g.put(r); err != nil {
				v = gate.Verdict{Action: gate.Deny, Rule: rule.name, Message: err.Error()}
			}
		}
		if rank[v.Action] > rank[verdict.Action] {
			verdict = v
		}
	}
	if q.body, err = json.Marshal(g); err != nil {
		q.fail(err)
		return
	}
	if q.settle(verdict) {
		q.pass(q.graphql)
	}
}

// settle writes a decision down and reports whether to go on. When not, it has
// told the client.
func (q *request) settle(v gate.Verdict) bool {
	var reply json.RawMessage
	e := &q.event
	e.Rule, e.Message, e.Decision = v.Rule, v.Message, v.Action
	if q.cfg.LogBodies && !q.reads {
		e.Body = q.body
	}
	switch {
	case q.client.Policy.observe:
		e.Observed, e.Decision = v.Action, gate.Allow
	case v.Action == gate.Ask:
		e.Asked, e.Decision = true, gate.Deny
		a, err := q.ask(q.r.Context())
		if err != nil {
			e.Error, a = err.Error(), Answer{Message: "Nobody could be asked."}
		}
		if e.Message = cmp.Or(a.Message, v.Message, "The answer was no."); a.Allow {
			e.Decision, e.Message = gate.Allow, a.Message
		} else if len(a.Reply) > 0 {
			reply, e.Replied = a.Reply, true
		}
	}
	if e.Decision == gate.Deny {
		e.Message = cmp.Or(e.Message, "This is not allowed.")
	}
	if !q.reads {
		if err := q.write(gate.Decided); err != nil {
			q.fail(errors.New("the audit log cannot be written"))
			return false
		}
	}
	if e.Decision == gate.Allow {
		return true
	}
	if e.Replied {
		q.w.Header().Set("Content-Type", "application/json; charset=utf-8")
		n, err := q.w.Write(reply)
		q.done(http.StatusOK, int64(n), err)
		return false
	}
	answer(q.w, http.StatusForbidden, e.Message)
	q.done(http.StatusForbidden, 0, nil)
	return false
}

func (q *request) ask(ctx context.Context) (Answer, error) {
	if q.upload {
		return Answer{Message: "Nobody can be asked about an upload."}, nil
	}
	question := Question{Event: q.event, Query: q.r.URL.RawQuery, Send: q.body, Vars: q.client.Vars}
	question.Path = q.path
	if q.opts.Ask != nil {
		return q.opts.Ask(ctx, question)
	}
	return q.cfg.Ask.Ask(ctx, question)
}

// Perform sends what somebody was asked about, after they said yes. The rules
// are not asked again, but the audit log gets it.
func (p *Proxy) Perform(ctx context.Context, q Question) (int, []byte, error) {
	at := p.api + q.Path
	if q.Path == "/graphql" {
		at = p.graphql
	}
	if q.Query != "" {
		at += "?" + q.Query
	}
	e := q.Event
	e.Decision, e.Asked, e.Error, e.Message = gate.Allow, true, "", "Somebody agreed."
	e.Time, e.Phase = time.Now(), gate.Decided
	if err := p.log.Write(e); err != nil {
		return 0, nil, fmt.Errorf("the audit log cannot be written: %w", err)
	}
	began := time.Now()
	res, err := p.send(ctx, q.Method, at, http.Header{"Content-Type": {"application/json"}}, bytes.NewReader(q.Send), int64(len(q.Send)))
	var data []byte
	if err == nil {
		e.Status, e.Upstream = res.StatusCode, res.StatusCode
		data, err = io.ReadAll(io.LimitReader(res.Body, 10<<20))
		err = errors.Join(err, res.Body.Close())
	}
	if err != nil {
		e.Error = err.Error()
	}
	e.Time, e.Phase, e.Out, e.Millis = time.Now(), gate.Done, int64(len(data)), time.Since(began).Milliseconds()
	_ = p.log.Write(e)
	return e.Status, data, err
}

// send asks GitHub, with the real login.
func (p *Proxy) send(ctx context.Context, method, at string, header http.Header, body io.Reader, length int64) (*http.Response, error) {
	if length == 0 {
		body = nil
	}
	req, err := http.NewRequestWithContext(ctx, method, at, body)
	if err != nil {
		return nil, err
	}
	req.Header, req.ContentLength = header, length
	token, err := p.key.Token(ctx)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := p.http.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode == http.StatusUnauthorized {
		p.key.Forget()
		// The client would think that its own token is wrong.
		return nil, errors.Join(errors.New("GitHub refused the login of the proxy"), res.Body.Close())
	}
	return res, nil
}

var (
	sent     = []string{"Accept", "If-None-Match", "If-Modified-Since", "User-Agent", "X-Github-Api-Version", "Graphql-Features", "Range"}
	received = []string{"Content-Type", "Content-Disposition", "Content-Range", "Etag", "Last-Modified", "Retry-After", "Deprecation", "Sunset", "X-Github-Media-Type", "X-Github-Request-Id", "X-Oauth-Scopes", "X-Accepted-Oauth-Scopes", "X-Ratelimit-Limit", "X-Ratelimit-Remaining", "X-Ratelimit-Reset", "X-Ratelimit-Resource", "X-Ratelimit-Used"}
)

// pass sends the request on and hands back the answer.
func (q *request) pass(at string) {
	header := http.Header{}
	for _, h := range sent {
		if v := q.r.Header.Get(h); v != "" {
			header.Set(h, v)
		}
	}
	var body io.Reader = bytes.NewReader(q.body)
	length := int64(len(q.body))
	if length > 0 {
		header.Set("Content-Type", "application/json")
	}
	if q.stream != nil {
		body, length = q.stream, q.r.ContentLength
		q.event.In = length
		header.Set("Content-Type", q.r.Header.Get("Content-Type"))
	}
	if q.r.URL.RawQuery != "" {
		at += "?" + q.r.URL.RawQuery
	}
	res, err := q.send(q.r.Context(), q.r.Method, at, header, body, length)
	if err != nil {
		q.fail(err)
		return
	}
	defer func() { _ = res.Body.Close() }()
	q.event.Upstream = res.StatusCode
	for _, h := range received {
		if v := res.Header.Get(h); v != "" {
			q.w.Header().Set(h, v)
		}
	}
	for _, h := range []string{"Link", "Location"} {
		if v := res.Header.Get(h); v != "" {
			q.w.Header().Set(h, q.here(v))
		}
	}
	q.w.WriteHeader(res.StatusCode)
	n, err := io.Copy(q.w, res.Body)
	q.done(res.StatusCode, n, err)
}

// here makes links point to the proxy, unless the client believes that this is
// GitHub.
func (q *request) here(links string) string {
	if strings.EqualFold(q.r.Host, hostOf(q.api)) {
		return links
	}
	before, _, _ := strings.Cut(q.r.URL.EscapedPath(), q.path)
	return strings.ReplaceAll(links, q.api, "http://"+q.r.Host+strings.TrimSuffix(before, "/"))
}

// answer tells the client something in the way that GitHub does.
func answer(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
}

func (q *request) wrong(err error) {
	q.event.Decision, q.event.Message = gate.Deny, err.Error()
	answer(q.w, http.StatusBadRequest, err.Error())
	q.done(http.StatusBadRequest, 0, nil)
}

func (q *request) fail(err error) {
	q.event.Error = err.Error()
	answer(q.w, http.StatusBadGateway, "The GitHub proxy could not do this. Its audit log says why: "+q.event.ID)
	q.done(http.StatusBadGateway, 0, nil)
}

func (q *request) done(status int, out int64, err error) {
	q.event.Status, q.event.Out = status, out
	if err != nil {
		q.event.Error = err.Error()
	}
	if q.reads && q.event.Decision == gate.Allow && q.event.Error == "" && q.log.SkipReads() {
		return
	}
	_ = q.write(gate.Done) // it has happened already
}

func (q *request) write(phase string) error {
	e := q.event
	e.Time, e.Phase, e.Millis = time.Now(), phase, time.Since(q.began).Milliseconds()
	return q.log.Write(e)
}
