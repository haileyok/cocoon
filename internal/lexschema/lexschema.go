// Portions copied or ported from indigo (MIT); see third_party/indigo/LICENSE.

// Package lexschema decodes Lexicon schema documents into typed definitions.
//
// The types and JSON decoding are copied from indigo's atproto/lexicon
// package (dual MIT / Apache-2.0, Copyright (c) 2022-2026 Bluesky Social PBC,
// @whyrusleeping, and Contributors), so that which documents decode, and
// into what, is unchanged by cocoon dropping indigo. Only decoding and the
// permission-set metadata check are kept; record validation is not.
package lexschema

import (
	"encoding/json"
	"fmt"

	"github.com/haileyok/cocoon/internal/lexsyntax"
	"github.com/jcalabro/atmos"
)

// SchemaFile is a top-level Lexicon schema JSON object (file).
type SchemaFile struct {
	Type        string               `json:"$type,omitempty"` // com.atproto.lexicon.schema (if a record)
	Lexicon     int                  `json:"lexicon"`         // must be 1
	ID          string               `json:"id"`
	Description *string              `json:"description,omitempty"`
	Defs        map[string]SchemaDef `json:"defs"`
}

// SchemaDef is an enum type holding any one of the schema definition types.
type SchemaDef struct {
	Inner any
}

func (s SchemaDef) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.Inner)
}

func (s *SchemaDef) UnmarshalJSON(b []byte) error {
	t, err := ExtractTypeJSON(b)
	if err != nil {
		return err
	}
	switch t {
	case "record":
		v := new(SchemaRecord)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "query":
		v := new(SchemaQuery)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "procedure":
		v := new(SchemaProcedure)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "subscription":
		v := new(SchemaSubscription)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "permission-set":
		v := new(SchemaPermissionSet)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "permission":
		v := new(SchemaPermission)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "boolean":
		v := new(SchemaBoolean)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "integer":
		v := new(SchemaInteger)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "string":
		v := new(SchemaString)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "bytes":
		v := new(SchemaBytes)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "cid-link":
		v := new(SchemaCIDLink)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "array":
		v := new(SchemaArray)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "object":
		v := new(SchemaObject)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "blob":
		v := new(SchemaBlob)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "params":
		v := new(SchemaParams)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "token":
		v := new(SchemaToken)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "ref":
		v := new(SchemaRef)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "union":
		v := new(SchemaUnion)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	case "unknown":
		v := new(SchemaUnknown)
		if err = json.Unmarshal(b, v); err != nil {
			return err
		}
		s.Inner = *v
		return nil
	default:
		return fmt.Errorf("unexpected schema type: %s", t)
	}
}

type SchemaRecord struct {
	Type        string       `json:"type"` // "record"
	Description *string      `json:"description,omitempty"`
	Key         string       `json:"key"`
	Record      SchemaObject `json:"record"`
}

type SchemaQuery struct {
	Type        string        `json:"type"` // "query"
	Description *string       `json:"description,omitempty"`
	Parameters  *SchemaParams `json:"parameters"`       // optional
	Output      *SchemaBody   `json:"output"`           // optional
	Errors      []SchemaError `json:"errors,omitempty"` // optional
}

type SchemaProcedure struct {
	Type        string        `json:"type"` // "procedure"
	Description *string       `json:"description,omitempty"`
	Parameters  *SchemaParams `json:"parameters"`       // optional
	Output      *SchemaBody   `json:"output"`           // optional
	Errors      []SchemaError `json:"errors,omitempty"` // optional
	Input       *SchemaBody   `json:"input"`            // optional
}

type SchemaSubscription struct {
	Type        string        `json:"type"` // "subscription"
	Description *string       `json:"description,omitempty"`
	Parameters  *SchemaParams `json:"parameters"` // optional
	Message     SchemaMessage `json:"message"`
}

type SchemaPermissionSet struct {
	Type        string             `json:"type"` // "permission-set"
	Description *string            `json:"description,omitempty"`
	Title       *string            `json:"title,omitempty"`
	TitleLang   map[string]string  `json:"title:lang,omitempty"`
	Detail      *string            `json:"detail,omitempty"`
	DetailLang  map[string]string  `json:"detail:lang,omitempty"`
	Permissions []SchemaPermission `json:"permissions"`
}

type SchemaPermission struct {
	Type        string  `json:"type"` // "permission"
	Description *string `json:"description,omitempty"`

	Resource   string   `json:"resource"`
	Collection []string `json:"collection,omitempty"`
	Action     []string `json:"action,omitempty"`
	LXM        []string `json:"lxm,omitempty"`
	Audience   string   `json:"aud,omitempty"`
	InheritAud bool     `json:"inheritAud,omitempty"`
}

type SchemaBody struct {
	Description *string    `json:"description,omitempty"`
	Encoding    string     `json:"encoding"` // required, mimetype
	Schema      *SchemaDef `json:"schema"`   // optional; type:object, type:ref, or type:union
}

type SchemaMessage struct {
	Description *string     `json:"description,omitempty"`
	Schema      SchemaUnion `json:"schema"` // required; type:union only
}

type SchemaError struct {
	Name        string  `json:"name"`
	Description *string `json:"description"`
}

type SchemaBoolean struct {
	Type        string  `json:"type"` // "boolean"
	Description *string `json:"description,omitempty"`
	Default     *bool   `json:"default,omitempty"`
	Const       *bool   `json:"const,omitempty"`
}

type SchemaInteger struct {
	Type        string  `json:"type"` // "integer"
	Description *string `json:"description,omitempty"`
	Minimum     *int    `json:"minimum,omitempty"`
	Maximum     *int    `json:"maximum,omitempty"`
	Enum        []int   `json:"enum,omitempty"`
	Default     *int    `json:"default,omitempty"`
	Const       *int    `json:"const,omitempty"`
}

type SchemaString struct {
	Type         string   `json:"type"` // "string"
	Description  *string  `json:"description,omitempty"`
	Format       *string  `json:"format,omitempty"`
	MinLength    *int     `json:"minLength,omitempty"`
	MaxLength    *int     `json:"maxLength,omitempty"`
	MinGraphemes *int     `json:"minGraphemes,omitempty"`
	MaxGraphemes *int     `json:"maxGraphemes,omitempty"`
	KnownValues  []string `json:"knownValues,omitempty"`
	Enum         []string `json:"enum,omitempty"`
	Default      *string  `json:"default,omitempty"`
	Const        *string  `json:"const,omitempty"`
}

type SchemaBytes struct {
	Type        string  `json:"type"` // "bytes"
	Description *string `json:"description,omitempty"`
	MinLength   *int    `json:"minLength,omitempty"`
	MaxLength   *int    `json:"maxLength,omitempty"`
}

type SchemaCIDLink struct {
	Type        string  `json:"type"` // "cid-link"
	Description *string `json:"description,omitempty"`
}

type SchemaArray struct {
	Type        string    `json:"type"` // "array"
	Description *string   `json:"description,omitempty"`
	Items       SchemaDef `json:"items"`
	MinLength   *int      `json:"minLength,omitempty"`
	MaxLength   *int      `json:"maxLength,omitempty"`
}

type SchemaObject struct {
	Type        string               `json:"type"` // "object"
	Description *string              `json:"description,omitempty"`
	Properties  map[string]SchemaDef `json:"properties"`
	Required    []string             `json:"required,omitempty"`
	Nullable    []string             `json:"nullable,omitempty"`
}

type SchemaBlob struct {
	Type        string   `json:"type"` // "blob"
	Description *string  `json:"description,omitempty"`
	Accept      []string `json:"accept,omitempty"`
	MaxSize     *int     `json:"maxSize,omitempty"`
}

type SchemaParams struct {
	Type        string               `json:"type"` // "params"
	Description *string              `json:"description,omitempty"`
	Properties  map[string]SchemaDef `json:"properties"` // boolean, integer, string, or unknown; or an array of these types
	Required    []string             `json:"required,omitempty"`
}

type SchemaToken struct {
	Type        string  `json:"type"` // "token"
	Description *string `json:"description,omitempty"`
	// the fully-qualified identifier of this token. this is not included in the schema file; it must be added when parsing
	FullName string `json:"-"`
}

type SchemaRef struct {
	Type        string  `json:"type"` // "ref"
	Description *string `json:"description,omitempty"`
	Ref         string  `json:"ref"`
}

type SchemaUnion struct {
	Type        string   `json:"type"` // "union"
	Description *string  `json:"description,omitempty"`
	Refs        []string `json:"refs"`
	Closed      *bool    `json:"closed,omitempty"`
}

type SchemaUnknown struct {
	Type        string  `json:"type"` // "unknown"
	Description *string `json:"description,omitempty"`
}

// Helper type for extracting record type from JSON
type genericSchemaDef struct {
	Type string `json:"type"`
}

// ExtractTypeJSON parses the "type" field from a JSON schema definition.
func ExtractTypeJSON(b []byte) (string, error) {
	var gsd genericSchemaDef
	if err := json.Unmarshal(b, &gsd); err != nil {
		return "", err
	}

	return gsd.Type, nil
}

func (s *SchemaPermissionSet) CheckSchema() error {
	if s.Type != "permission-set" {
		return fmt.Errorf("expected 'permission-set' schema")
	}
	for lang := range s.TitleLang {
		err := lexsyntax.ValidLanguage(lang)
		if err != nil {
			return err
		}
	}
	for lang := range s.DetailLang {
		err := lexsyntax.ValidLanguage(lang)
		if err != nil {
			return err
		}
	}
	for _, p := range s.Permissions {
		if err := p.CheckSchema(); err != nil {
			return err
		}
	}
	return nil
}

func (s *SchemaPermission) CheckSchema() error {
	if s.Type != "permission" {
		return fmt.Errorf("expected 'permission' schema")
	}
	switch s.Resource {
	case "repo":
		if len(s.Collection) == 0 {
			return fmt.Errorf("repo permission requires 'collection'")
		}
		for _, coll := range s.Collection {
			if coll == "*" {
				return fmt.Errorf("repo permission does not support wildcard when in permission set")
			}
			_, err := atmos.ParseNSID(coll)
			if err != nil {
				return fmt.Errorf("repo permission: %w", err)
			}
		}
		for _, act := range s.Action {
			if act != "create" && act != "update" && act != "delete" {
				return fmt.Errorf("repo permission unsupported action: %s", act)
			}
		}
	case "rpc":
		if len(s.LXM) == 0 {
			return fmt.Errorf("rpc permission requires 'lxm'")
		}
		for _, lxm := range s.LXM {
			if lxm == "*" {
				if s.Audience == "*" {
					return fmt.Errorf("rpc permission can't have both 'lxm' and 'aud' be '*'")
				}
				continue
			}
			_, err := atmos.ParseNSID(lxm)
			if err != nil {
				return fmt.Errorf("rpc permission: %w", err)
			}
		}
		if (s.InheritAud && s.Audience != "") || (!s.InheritAud && s.Audience == "") {
			return fmt.Errorf("rpc permission must have eith 'aud' or 'inheritAud' defined")
		}
		if s.Audience != "" && s.Audience != "*" {
			return fmt.Errorf("rpc permission 'aud' can't have service DID in permission set")
		}
	case "blob", "account", "identity":
		return fmt.Errorf("%s permission not allowed in permission sets", s.Resource)
	default:
		return fmt.Errorf("unsupported permission resource: %s", s.Resource)
	}
	return nil
}
