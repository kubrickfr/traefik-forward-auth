// Package routerule matches HTTP requests against Traefik v3 router rules.
//
// It is a trimmed-down port of github.com/traefik/traefik/v3/pkg/muxer/http as
// of Traefik v3.6.24, together with the parts of pkg/rules, pkg/ip and
// pkg/middlewares/requestdecorator that it depended on. Depending on Traefik as
// a library for this pulled in the whole Traefik module - 401 of the 426
// modules in the build graph, including the Kubernetes client - to get roughly
// 900 lines of matcher.
//
// Deliberate differences from upstream, all of which drop code this project
// cannot reach:
//
//   - Only the v3 rule syntax is supported. The v2 syntax and the multi-syntax
//     SyntaxParser indirection are gone; rules were already parsed as v3.
//   - No CNAME flattening. Upstream enables it via a host resolver, which this
//     project never configured, so the flattening branches were already dead.
//     One visible consequence: upstream's HostRegexp is
//     `re.MatchString(canonizedHost) || re.MatchString(flattenedHost)`, and with
//     no resolver the flattened host is always the empty string. A regexp that
//     matches the empty string - HostRegexp(`^$`), say - therefore matches every
//     request upstream, but only a request with an empty host here. This port is
//     the stricter of the two.
//   - No ParseDomains and no WithMatcher extension point; neither was used.
//   - Logging goes through this project's logger rather than zerolog.
//
// Matching behaviour is otherwise intended to be identical to upstream, and the
// upstream test cases are ported alongside to keep it that way.
package routerule

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vulcand/predicate"
)

// treeBuilder defines the type for a rule tree builder.
type treeBuilder func() *tree

// tree represents the parsed rule structure.
type tree struct {
	Matcher   string
	Not       bool
	Value     []string
	RuleLeft  *tree
	RuleRight *tree
}

const (
	andOperator = "and"
	orOperator  = "or"
)

// titleCase upper-cases the first letter and lower-cases the rest. Matcher
// names are ASCII, so this replaces upstream's use of golang.org/x/text/cases.
func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
}

// newPredicateParser constructs a predicate parser accepting the given matcher
// names. Each name is registered in its original, lower, upper and title case,
// matching upstream's leniency.
func newPredicateParser(matchers []string) (predicate.Parser, error) {
	parserFuncs := make(map[string]any)

	for _, matcherName := range matchers {
		fn := func(value ...string) treeBuilder {
			return func() *tree {
				return &tree{
					Matcher: matcherName,
					Value:   value,
				}
			}
		}
		parserFuncs[matcherName] = fn
		parserFuncs[strings.ToLower(matcherName)] = fn
		parserFuncs[strings.ToUpper(matcherName)] = fn
		parserFuncs[titleCase(matcherName)] = fn
	}

	return predicate.NewParser(predicate.Def{
		Operators: predicate.Operators{
			AND: andFunc,
			OR:  orFunc,
			NOT: notFunc,
		},
		Functions: parserFuncs,
	})
}

func andFunc(left, right treeBuilder) treeBuilder {
	return func() *tree {
		return &tree{
			Matcher:   andOperator,
			RuleLeft:  left(),
			RuleRight: right(),
		}
	}
}

func orFunc(left, right treeBuilder) treeBuilder {
	return func() *tree {
		return &tree{
			Matcher:   orOperator,
			RuleLeft:  left(),
			RuleRight: right(),
		}
	}
}

// invert pushes a negation down the tree, applying De Morgan's laws so that
// Not only ever ends up on leaves.
func invert(t *tree) *tree {
	switch t.Matcher {
	case orOperator:
		t.Matcher = andOperator
		t.RuleLeft = invert(t.RuleLeft)
		t.RuleRight = invert(t.RuleRight)
	case andOperator:
		t.Matcher = orOperator
		t.RuleLeft = invert(t.RuleLeft)
		t.RuleRight = invert(t.RuleRight)
	default:
		t.Not = !t.Not
	}

	return t
}

func notFunc(elem treeBuilder) treeBuilder {
	return func() *tree {
		return invert(elem())
	}
}

// checkRule validates that a leaf has usable arguments.
func checkRule(rule *tree) error {
	if len(rule.Value) == 0 {
		return fmt.Errorf("no args for matcher %s", rule.Matcher)
	}

	for _, v := range rule.Value {
		if len(v) == 0 {
			return fmt.Errorf("empty args for matcher %s, %v", rule.Matcher, rule.Value)
		}
	}

	return nil
}

type parser struct {
	parser       predicate.Parser
	matcherFuncs matcherBuilderFuncs
}

func newParser(funcs matcherBuilderFuncs) (*parser, error) {
	p, err := newPredicateParser(slices.Collect(maps.Keys(funcs)))
	if err != nil {
		return nil, err
	}

	return &parser{
		parser:       p,
		matcherFuncs: funcs,
	}, nil
}

func (p *parser) parse(rule string) (matchersTree, error) {
	parse, err := p.parser.Parse(rule)
	if err != nil {
		return matchersTree{}, fmt.Errorf("parsing rule %s: %w", rule, err)
	}

	build, ok := parse.(treeBuilder)
	if !ok {
		return matchersTree{}, errors.New("obtaining build tree")
	}

	var matchers matchersTree
	if err = matchers.addRule(build(), p.matcherFuncs); err != nil {
		return matchersTree{}, fmt.Errorf("adding rule %s: %w", rule, err)
	}

	return matchers, nil
}
