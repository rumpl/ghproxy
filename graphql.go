package ghproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
)

// graphQL is a request to the GraphQL API.
type graphQL struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables,omitempty"`
	Operation string         `json:"operationName,omitempty"`

	doc   *ast.QueryDocument
	op    *ast.OperationDefinition
	roots []root
}

// root is a field at the top of a request, which is what it does.
type root struct {
	field *ast.Field
	op    *Operation
	args  map[string]any
}

func parseGraphQL(body []byte) (*graphQL, error) {
	g := &graphQL{}
	if err := decode(body, g); err != nil {
		return nil, fmt.Errorf("this is no GraphQL request: %w", err)
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Input: g.Query}, 50000)
	if err != nil {
		return nil, fmt.Errorf("this is no GraphQL request: %w", err)
	}
	g.doc = doc
	switch {
	case len(doc.Operations) == 0:
		return nil, errors.New("this GraphQL request does nothing")
	case g.Operation != "":
		g.op = doc.Operations.ForName(g.Operation)
	case len(doc.Operations) == 1:
		g.op = doc.Operations[0]
	}
	if g.op == nil || g.op.Operation != ast.Query && g.op.Operation != ast.Mutation {
		return nil, errors.New("it is not clear what this GraphQL request does")
	}
	if g.Variables == nil {
		g.Variables = map[string]any{}
	}
	if err := g.collect(g.op.SelectionSet, nil); err != nil {
		return nil, err
	}
	if len(g.roots) == 0 {
		return nil, errors.New("this GraphQL request does nothing")
	}
	return g, nil
}

// collect finds all root fields, also those in fragments.
func (g *graphQL) collect(set ast.SelectionSet, inside []string) error {
	for _, s := range set {
		switch s := s.(type) {
		case *ast.Field:
			args := map[string]any{}
			for _, a := range s.Arguments {
				args[a.Name] = g.value(a.Value)
			}
			fields := args
			if input, ok := args["input"].(map[string]any); ok {
				fields = maps.Clone(input) // others may use the same variable
			}
			g.roots = append(g.roots, root{field: s, args: args, op: &Operation{Verb: string(g.op.Operation), What: s.Name, fields: fields}})
		case *ast.InlineFragment:
			if err := g.collect(s.SelectionSet, inside); err != nil {
				return err
			}
		case *ast.FragmentSpread:
			f := g.doc.Fragments.ForName(s.Name)
			if f == nil || slices.Contains(inside, s.Name) {
				return fmt.Errorf("the fragment %s is missing or uses itself", s.Name)
			}
			if err := g.collect(f.SelectionSet, append(slices.Clone(inside), s.Name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// value works out an argument, with the variables filled in.
func (g *graphQL) value(v *ast.Value) any {
	if v == nil {
		return nil
	}
	switch v.Kind {
	case ast.Variable:
		if set, ok := g.Variables[v.Raw]; ok {
			return set
		}
		if d := g.op.VariableDefinitions.ForName(v.Raw); d != nil {
			return g.value(d.DefaultValue)
		}
		return nil
	case ast.IntValue, ast.FloatValue:
		return json.Number(v.Raw)
	case ast.BooleanValue:
		return v.Raw == "true"
	case ast.NullValue:
		return nil
	case ast.ListValue:
		out := []any{}
		for _, c := range v.Children {
			out = append(out, g.value(c.Value))
		}
		return out
	case ast.ObjectValue:
		out := map[string]any{}
		for _, c := range v.Children {
			out[c.Name] = g.value(c.Value)
		}
		return out
	case ast.StringValue, ast.BlockValue, ast.EnumValue:
	}
	return v.Raw
}

// put sends the changed fields of a mutation as a variable of its own.
func (g *graphQL) put(r root) error {
	if _, ok := r.args["input"].(map[string]any); !ok || r.op.Verb != opMutation {
		return errors.New("only the input of a mutation can be changed")
	}
	name := "ghproxy_input"
	for i := 0; g.op.VariableDefinitions.ForName(name) != nil; i++ {
		name = fmt.Sprintf("ghproxy_input%d", i)
	}
	// All mutations of GitHub name their input like this.
	kind := strings.ToUpper(r.field.Name[:1]) + r.field.Name[1:] + "Input"
	g.op.VariableDefinitions = append(g.op.VariableDefinitions, &ast.VariableDefinition{Variable: name, Type: ast.NonNullNamedType(kind, nil)})
	g.Variables[name] = r.op.fields
	r.field.Arguments.ForName("input").Value = &ast.Value{Kind: ast.Variable, Raw: name}
	var b bytes.Buffer
	formatter.NewFormatter(&b).FormatQueryDocument(g.doc)
	g.Query = b.String()
	return nil
}

// ids returns the ids that an operation is about, and the targets that are plain
// to see.
func (r root) ids() (ids []string, plain []Target) {
	if r.op.Verb == opQuery {
		if owner, name := texts(r.args, "owner"), texts(r.args, "name"); r.field.Name == "repository" && len(owner) == 1 && len(name) == 1 {
			return nil, []Target{{Repo: owner[0] + "/" + name[0]}}
		}
		if r.field.Name == "resource" {
			return nil, []Target{{}}
		}
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, one := range v {
				walk(one)
			}
		case map[string]any:
			for key, one := range v {
				switch {
				case key == "clientMutationId":
				case key == "repositoryNameWithOwner":
					for _, name := range texts(one, "") {
						plain = append(plain, Target{Repo: name})
					}
				case key == "id" || key == "ids" || strings.HasSuffix(key, "Id") || strings.HasSuffix(key, "Ids"):
					ids = append(ids, texts(one, "")...)
				default:
					walk(one)
				}
			}
		}
	}
	walk(r.args)
	slices.Sort(ids)
	return slices.Compact(ids), plain
}

func decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("there is more than one JSON value")
	}
	return nil
}
