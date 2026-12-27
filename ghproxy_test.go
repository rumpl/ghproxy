package ghproxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secret = "the-real-login"

// world is a GitHub that repeats what it is told, and the proxy in front of it.
type world struct {
	t      *testing.T
	proxy  *Proxy
	token  string
	got    []string // what reached GitHub, but lookups
	events []Event
	asked  *Question
	reply  json.RawMessage
}

func newWorld(t *testing.T, rules string) *world {
	t.Helper()
	w := &world{t: t}
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the login went to another server")
		}
		_, _ = rw.Write([]byte("the log"))
	}))
	t.Cleanup(other.Close)
	hub := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Errorf("GitHub got the login %q", r.Header.Get("Authorization"))
		}
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.Contains(string(body), "nodes(ids"):
			var in struct{ Variables struct{ IDs []string } }
			_ = json.Unmarshal(body, &in)
			known := map[string]string{
				"PR_5": `{"__typename":"PullRequest","number":5,"repository":{"nameWithOwner":"o/r"}}`, "PR_other": `{"__typename":"PullRequest","number":5,"repository":{"nameWithOwner":"x/y"}}`,
				"U_1": `{"__typename":"User"}`,
			}
			var nodes []string
			for _, id := range in.Variables.IDs {
				if known[id] == "" {
					known[id] = "null"
				}
				nodes = append(nodes, known[id])
			}
			_, _ = rw.Write([]byte(`{"data":{"nodes":[` + strings.Join(nodes, ",") + `]}}`))
			return
		case r.URL.Path == "/repositories/7":
			_, _ = rw.Write([]byte(`{"full_name":"o/r"}`))
			return
		case strings.HasSuffix(r.URL.Path, "/logs"):
			http.Redirect(rw, r, other.URL+"/log", http.StatusFound)
		}
		rw.Header().Set("Link", `<http://`+r.Host+`/repositories/7/issues?page=2>; rel="next"`)
		w.got = append(w.got, r.Method+" "+r.URL.RequestURI()+" "+string(body))
		_, _ = rw.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(hub.Close)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(strings.NewReader("api: '" + hub.URL + "'\ncredential: {file: '" + filepath.Join(dir, "token") + "'}\nlog_bodies: true\naudit: {file: '" + filepath.Join(dir, "audit") + "', required: true}\npolicies:\n  p:\n    rules:\n" + rules))
	if err != nil {
		t.Fatal(err)
	}
	w.proxy, err = New(t.Context(), cfg, Options{
		Audit: func(e Event) error { w.events = append(w.events, e); return nil },
		Ask: func(_ context.Context, q Question) (Answer, error) {
			w.asked = &q
			return Answer{Message: "I asked.", Reply: w.reply}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.proxy.Close() })
	if w.token, err = w.proxy.Open(Session{Name: "me", Policy: "p", Vars: map[string]List{"repo": {"o/r"}, "task": {"t1"}}}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) do(method, path, body string) *httptest.ResponseRecorder {
	w.t.Helper()
	r := httptest.NewRequestWithContext(w.t.Context(), method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "token "+w.token)
	rec := httptest.NewRecorder()
	w.proxy.ServeHTTP(rec, r)
	return rec
}

func query(q string, vars map[string]any) string {
	data, _ := json.Marshal(map[string]any{"query": q, "variables": vars})
	return string(data)
}

const rules = `
    - {name: private, deny: private, message: That is private.}
    - {allow: read}
    - {deny: review, body: {event: [APPROVE, REQUEST_CHANGES]}, message: Only comment.}
    - {allow: [comment, review], repos: "${repo}", append: {body: "\n<!-- ${task} -->"}}
    - {ask: merge, repos: "${repo}"}
    - {allow: label, repos: "${repo}", numbers: "5", limit: {times: 1, per: 1h}}
`

func TestRules(t *testing.T) {
	t.Parallel()
	const approve = `mutation($input: AddPullRequestReviewInput!){addPullRequestReview(input:$input){clientMutationId}}`
	input := func(event, id string) map[string]any {
		return map[string]any{"input": map[string]any{"event": event, "pullRequestId": id, "body": "hi"}}
	}
	for name, c := range map[string]struct {
		method, path, body string
		want               int
		sent               string // has to be in what GitHub gets
	}{
		"read":               {"GET", "/repos/x/y/pulls?state=open", "", 200, "/repos/x/y/pulls?state=open"},
		"enterprise path":    {"GET", "/api/v3/repos/x/y", "", 200, "GET /repos/x/y"},
		"private":            {"GET", "/user/keys", "", 403, ""},
		"private, by number": {"GET", "/repositories/7/actions/secrets", "", 403, ""},
		"other case":         {"GET", "/USER/Keys", "", 403, ""},
		"comment":            {"POST", "/repos/o/r/issues/5/comments", `{"body":"hi"}`, 200, `{"body":"hi\n\u003c!-- t1 --\u003e"}`},
		"other repository":   {"POST", "/repos/x/y/issues/5/comments", `{"body":"hi"}`, 403, ""},
		"by number":          {"POST", "/repositories/7/issues/5/comments", `{"body":"hi"}`, 200, "t1"},
		"dots":               {"POST", "/repos/o/r/../../x/y/issues/5/comments", `{}`, 400, ""},
		"escaped dots":       {"POST", "/repos/o/r/%2e%2e/%2e%2e/x/y", `{}`, 400, ""},
		"approve":            {"POST", "/repos/o/r/pulls/5/reviews", `{"event":"APPROVE"}`, 403, ""},
		"approve, twice":     {"POST", "/repos/o/r/pulls/5/reviews", `{"event":"COMMENT","event":"APPROVE"}`, 403, ""},
		"comment, twice":     {"POST", "/repos/o/r/pulls/5/reviews", `{"event":"APPROVE","event":"COMMENT"}`, 200, `"event":"COMMENT"`},
		"other method":       {"POST", "/repos/o/r/pulls/5/reviews?_method=DELETE", `{}`, 400, ""},
		"push":               {"PUT", "/repos/o/r/contents/a", `{"content":""}`, 403, ""},
		"no JSON":            {"POST", "/repos/o/r/issues/5/comments", `body=hi`, 400, ""},
		"wrong issue":        {"POST", "/repos/o/r/issues/6/labels", `{"labels":["a"]}`, 403, ""},

		"query":              {"POST", "/graphql", query(`{viewer{login} repository(owner:"x",name:"y"){id}}`, nil), 200, "viewer"},
		"review":             {"POST", "/api/graphql", query(approve, input("COMMENT", "PR_5")), 200, "t1"},
		"approve, GraphQL":   {"POST", "/graphql", query(approve, input("APPROVE", "PR_5")), 403, ""},
		"other one, GraphQL": {"POST", "/graphql", query(approve, input("COMMENT", "PR_other")), 403, ""},
		"unknown, GraphQL":   {"POST", "/graphql", query(approve, input("COMMENT", "PR_none")), 403, ""},
		"written out":        {"POST", "/graphql", query(`mutation{addComment(input:{subjectId:"PR_5",body:"hi"}){clientMutationId}}`, nil), 200, "$ghproxy_input: AddCommentInput!"},
		"hidden in a crowd":  {"POST", "/graphql", query(`mutation{a:addComment(input:{subjectId:"PR_5",body:"hi"}){clientMutationId} ...on Mutation{...F}} fragment F on Mutation{deleteRef(input:{refId:"x"}){clientMutationId}}`, nil), 403, ""},
		"two operations":     {"POST", "/graphql", query(`query A{viewer{login}} mutation B{deleteRef(input:{refId:"x"}){clientMutationId}}`, nil), 400, ""},
		"GraphQL by GET":     {"GET", "/graphql?query=mutation", "", 400, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, rules)
			rec := w.do(c.method, c.path, c.body)
			if rec.Code != c.want {
				t.Fatalf("got %d %s", rec.Code, rec.Body)
			}
			if sent := strings.Join(w.got, "\n"); (c.want == 200) != (sent != "") || !strings.Contains(sent, c.sent) {
				t.Errorf("GitHub got %q", sent)
			}
			log, err := os.ReadFile(w.proxy.cfg.Audit.File)
			if err != nil || len(w.events) == 0 || strings.Contains(string(log), secret) || strings.Contains(string(log), w.token) {
				t.Errorf("the audit log is wrong: %v\n%s", err, log)
			}
			if last := w.events[len(w.events)-1]; last.Phase != "done" || last.Status != c.want || last.Client != "me" {
				t.Errorf("logged %+v", last)
			}
		})
	}
}

func TestAskAndPerform(t *testing.T) {
	t.Parallel()
	w := newWorld(t, rules)
	rec := w.do("PUT", "/repos/o/r/pulls/5/merge", `{"merge_method":"squash"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "I asked.") || len(w.got) != 0 || w.asked == nil {
		t.Fatalf("got %d %s, sent %q", rec.Code, rec.Body, w.got)
	}
	if a := w.asked.Operations[0].About[0]; a.Repo != "o/r" || a.Number != 5 {
		t.Errorf("asked about %+v", a)
	}
	// It can be kept somewhere until somebody agrees.
	data, err := json.Marshal(w.asked)
	if err != nil {
		t.Fatal(err)
	}
	var later Question
	if err := json.Unmarshal(data, &later); err != nil {
		t.Fatal(err)
	}
	if status, _, err := w.proxy.Perform(t.Context(), later); err != nil || status != 200 || len(w.got) != 1 || w.got[0] != `PUT /repos/o/r/pulls/5/merge {"merge_method":"squash"}` {
		t.Errorf("got %d, %v, sent %q", status, err, w.got)
	}
}

func TestReplyInsteadOfGitHub(t *testing.T) {
	t.Parallel()
	w := newWorld(t, rules)
	w.reply = json.RawMessage(`{"merged":"later"}`)
	rec := w.do("PUT", "/repos/o/r/pulls/5/merge", "{}")
	if rec.Code != http.StatusOK || rec.Body.String() != `{"merged":"later"}` || len(w.got) != 0 {
		t.Fatalf("got %d %s, sent %q", rec.Code, rec.Body, w.got)
	}
	if e := w.events[len(w.events)-1]; !e.Replied || e.Decision != "deny" || e.Status != http.StatusOK {
		t.Errorf("the log says %+v", e)
	}
}

func TestLimitsLinksAndRedirects(t *testing.T) {
	t.Parallel()
	w := newWorld(t, rules)
	for i, want := range []int{200, 403} {
		if rec := w.do("POST", "/repos/o/r/issues/5/labels", `{"labels":["a"]}`); rec.Code != want {
			t.Errorf("label %d: %d", i, rec.Code)
		}
	}
	if link := w.do("GET", "/api/v3/repos/o/r/issues", "").Header().Get("Link"); link != `<http://example.com/api/v3/repositories/7/issues?page=2>; rel="next"` {
		t.Errorf("the next page is at %s", link)
	}
	if body := w.do("GET", "/repos/o/r/actions/jobs/1/logs", "").Body.String(); body != "the log" {
		t.Errorf("the log is %q", body)
	}
	w.proxy.CloseSession(w.token)
	if rec := w.do("GET", "/repos/o/r", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("a closed session still works: %d", rec.Code)
	}
}

func TestMistakes(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"policies: {a: {rules: [{allow: everything}]}}":              "is no group",
		"policies: {a: {rules: [{allow: 'GET pulls'}]}}":             "is no group",
		"groups: {a: [b], b: [a]}":                                   "has itself in it",
		"policies: {a: {rules: [{deny: read, set: {a: b}}]}}":        "cannot be changed",
		"policies: {a: {rules: [{allow: read, limit: {times: 0}}]}}": "needs times and per",
		"api: 'https://me:token@api.github.com'":                     "without a login",
	} {
		if _, err := Load(strings.NewReader(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
}
