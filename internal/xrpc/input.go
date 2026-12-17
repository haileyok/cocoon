package xrpc

import (
	"encoding/json"
	"maps"

	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/labstack/echo/v4"
)

const bodyKey = "xrpc.body"

// Input returns what the request's handler was given, by name: the query
// parameters that CheckParams parsed and the properties of the JSON body, once
// Bind or ReadBody has read it. It is for logs, which have to name what the
// handler acted on and not what another reading of the request would find.
func Input(e echo.Context) map[string]any {
	in := map[string]any{}
	if p, ok := e.Get(paramsKey).(*lexicon.Params); ok {
		maps.Copy(in, p.All())
	}
	if b, ok := e.Get(bodyKey).(*Body); ok {
		// Into a map, encoding/json reads names as lexicon.Decode does.
		_ = json.Unmarshal(b.raw, &in)
	}
	return in
}
