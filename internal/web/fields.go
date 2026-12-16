package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/kotoyants/secrets-ui/internal/provider"
)

// A secret value that holds a JSON config, or a JS config of the form
//
//	window.CONFIG = {...};   (also var/let/const X = ...; the object must be valid JSON)
//
// can be viewed and edited field by field ("Fields" tab). Each scalar inside it is a
// leaf addressed by a path such as links.join or items[0].url. Leaf values can change,
// leaves can be removed and string fields added to the root object: saving rewrites
// just those bytes, so key order, formatting, escapes and the JS wrapper of the rest
// are kept byte for byte.

// leafType is the JSON type of a leaf.
type leafType string

const (
	leafString leafType = "string"
	leafNumber leafType = "number"
	leafBool   leafType = "boolean"
	leafNull   leafType = "null"
)

// leaf is one scalar inside a structured value. Start/End are the byte range of
// its JSON token within the whole value; Container/Member locate it in Containers.
type leaf struct {
	Path              string
	Type              leafType
	Value             string // decoded string, or the literal text of a number/bool/null
	Start, End        int
	Container, Member int
}

// member is one entry of an object or array: Start is the key (or, in arrays, the
// value) start, KeyEnd the end of the key token, ValStart/End the value's range.
type member struct {
	Key                          string
	Start, KeyEnd, ValStart, End int
}

// container is one object or array; Open/Close are the offsets of its brackets.
type container struct {
	Array       bool
	Open, Close int
	Members     []member
}

// structured is a value parsed for the Fields tab. Containers[0] is the root.
type structured struct {
	Wrapper    string // e.g. "window.CONFIG = …;" for JS, "" for plain JSON
	Leaves     []leaf
	Containers []container
	value      string // the parsed value, for copying its formatting
}

// jsAssign matches the start of a JS config: an optional declaration keyword and
// an (optionally dotted) identifier being assigned.
var jsAssign = regexp.MustCompile(`^\s*(?:(?:var|let|const)\s+)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\s*=\s*`)

// jsTail is what may follow the object in a JS config.
var jsTail = regexp.MustCompile(`^\s*;?\s*$`)

// parseStructured parses v for the Fields tab. It reports false unless v is a JSON
// object or array (optionally wrapped in a JS assignment) with at least one leaf.
func parseStructured(v string) (*structured, bool) {
	st, ok := parseConfig(v)
	if !ok || len(st.Leaves) == 0 {
		return nil, false
	}
	return st, true
}

// parseConfig is parseStructured without the leaf requirement: "{}" parses too.
func parseConfig(v string) (*structured, bool) {
	start, wrapper := 0, ""
	if t := strings.TrimLeft(v, " \t\r\n"); !strings.HasPrefix(t, "{") && !strings.HasPrefix(t, "[") {
		m := jsAssign.FindStringIndex(v)
		if m == nil {
			return nil, false
		}
		start = m[1]
		wrapper = strings.TrimSpace(v[:start]) + " …"
	}
	body := v[start:]
	st, end, err := scanLeaves(body)
	if err != nil {
		return nil, false
	}
	rest := body[end:]
	if wrapper == "" {
		if strings.TrimSpace(rest) != "" {
			return nil, false
		}
	} else {
		if !jsTail.MatchString(rest) {
			return nil, false
		}
		if strings.Contains(rest, ";") {
			wrapper += ";"
		}
	}
	for i := range st.Leaves {
		st.Leaves[i].Start += start
		st.Leaves[i].End += start
	}
	for i := range st.Containers {
		c := &st.Containers[i]
		c.Open += start
		c.Close += start
		for j := range c.Members {
			m := &c.Members[j]
			m.Start, m.KeyEnd, m.ValStart, m.End = m.Start+start, m.KeyEnd+start, m.ValStart+start, m.End+start
		}
	}
	st.Wrapper, st.value = wrapper, v
	return st, true
}

// scanLeaves reads one JSON object or array from the start of s and returns its
// leaves and containers and the offset just after it.
func scanLeaves(s string) (*structured, int, error) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()

	type frame struct {
		array bool
		path  string
		next  int    // next array index
		key   string // pending object key
		isKey bool   // next string token in this object is a key
		c     int    // index in st.Containers
		m     member // pending member (key and value start so far)
		in    member // this container as a member of its parent
	}
	var (
		stack []*frame
		st    = &structured{}
		prev  int // offset after the previous token
	)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, 0, err
		}
		end := int(dec.InputOffset())
		// Between tokens there is only whitespace and ':' / ','.
		start := prev + strings.IndexFunc(s[prev:end], func(r rune) bool {
			return !strings.ContainsRune(" \t\r\n:,", r)
		})
		prev = end

		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
			st.Containers[top.c].Close = start
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return st, end, nil
			}
			parent := stack[len(stack)-1]
			top.in.End = end
			st.Containers[parent.c].Members = append(st.Containers[parent.c].Members, top.in)
			continue
		}
		if top != nil && !top.array && top.isKey {
			top.key, top.isKey = tok.(string), false
			top.m = member{Key: top.key, Start: start, KeyEnd: end}
			continue
		}
		path := ""
		switch {
		case top == nil:
		case top.array:
			path = top.path + "[" + strconv.Itoa(top.next) + "]"
			top.next++
			top.m = member{Start: start, KeyEnd: start}
		default:
			path = joinPath(top.path, top.key)
			top.isKey = true
		}
		if top != nil {
			top.m.ValStart = start
		}
		if t, ok := tok.(json.Delim); ok { // '{' or '['
			f := &frame{array: t == '[', path: path, isKey: t == '{', c: len(st.Containers)}
			if top != nil {
				f.in = top.m
			}
			st.Containers = append(st.Containers, container{Array: t == '[', Open: start})
			stack = append(stack, f)
			continue
		}
		if top == nil {
			return nil, 0, errors.New("not an object or array")
		}
		l := leaf{Path: path, Start: start, End: end, Container: top.c, Member: len(st.Containers[top.c].Members)}
		switch t := tok.(type) {
		case string:
			l.Type, l.Value = leafString, t
		case json.Number:
			l.Type, l.Value = leafNumber, t.String()
		case bool:
			l.Type, l.Value = leafBool, strconv.FormatBool(t)
		case nil:
			l.Type, l.Value = leafNull, "null"
		}
		st.Leaves = append(st.Leaves, l)
		top.m.End = end
		st.Containers[top.c].Members = append(st.Containers[top.c].Members, top.m)
	}
}

var identRe = regexp.MustCompile(`^[A-Za-z_$][\w$-]*$`)

// joinPath appends object key k to path: a.b, or a["odd key"] when k is not identifier-like.
func joinPath(path, k string) string {
	if !identRe.MatchString(k) {
		return path + "[" + jsonString(k) + "]"
	}
	if path == "" {
		return k
	}
	return path + "." + k
}

var jsonNumberRe = regexp.MustCompile(`^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$`)

// encodeLeaf returns the JSON token for a new value of l. Numbers and booleans keep
// their type (an invalid value is an error); a null leaf takes a JSON scalar as typed,
// or any other text as a string.
func encodeLeaf(l leaf, v string) (string, error) {
	switch l.Type {
	case leafNumber:
		v = strings.TrimSpace(v)
		if !jsonNumberRe.MatchString(v) {
			return "", errorf(l.Path + " must be a number.")
		}
		return v, nil
	case leafBool:
		v = strings.TrimSpace(v)
		if v != "true" && v != "false" {
			return "", errorf(l.Path + " must be true or false.")
		}
		return v, nil
	case leafNull:
		t := strings.TrimSpace(v)
		if t == "null" || t == "true" || t == "false" || jsonNumberRe.MatchString(t) {
			return t, nil
		}
	}
	return jsonString(v), nil
}

// applyLeaves returns value with the leaves whose new value (by index in s.Leaves)
// differs from the current one rewritten, and the paths that changed.
func applyLeaves(value string, s *structured, values map[int]string) (string, []string, error) {
	type edit struct {
		start, end int
		tok        string
	}
	var edits []edit
	var changed []string
	for i, l := range s.Leaves {
		v, ok := values[i]
		if !ok || v == l.Value {
			continue
		}
		tok, err := encodeLeaf(l, v)
		if err != nil {
			return "", nil, err
		}
		edits = append(edits, edit{l.Start, l.End, tok})
		changed = append(changed, l.Path)
	}
	slices.SortFunc(edits, func(a, b edit) int { return b.start - a.start })
	for _, e := range edits {
		value = value[:e.start] + e.tok + value[e.end:]
	}
	if len(edits) > 0 {
		if _, ok := parseStructured(value); !ok { // defensive: never write a broken config
			return "", nil, fmt.Errorf("fields: rewritten value no longer parses")
		}
	}
	return value, changed, nil
}

// newField is a top-level field to add; its value is always stored as a JSON string.
type newField struct {
	Name, Value string
}

// fieldEdit is what the Fields form asks to do to one config value.
type fieldEdit struct {
	Values map[int]string // new leaf values by leaf index
	Delete map[int]bool   // leaves to remove, by leaf index
	Add    []newField     // fields to append to the root object
}

// applyFields returns value with e applied: leaf values first, then deletions, then
// additions, and reports whether anything changed. Untouched bytes stay as they are.
func applyFields(value string, s *structured, e fieldEdit) (string, bool, error) {
	values := map[int]string{}
	for i, v := range e.Values {
		if !e.Delete[i] {
			values[i] = v
		}
	}
	v, paths, err := applyLeaves(value, s, values)
	if err != nil {
		return "", false, err
	}
	changed := len(paths) > 0

	del := slices.Sorted(maps.Keys(e.Delete))
	slices.Reverse(del) // later leaves first: earlier leaves keep their index and offsets
	for _, i := range del {
		if !e.Delete[i] {
			continue
		}
		cur, ok := parseConfig(v)
		if !ok || i < 0 || i >= len(cur.Leaves) {
			return "", false, errorf("Invalid form.")
		}
		start, end := memberRange(cur, cur.Leaves[i])
		v = v[:start] + v[end:]
		changed = true
	}

	if len(e.Add) > 0 {
		if v, err = addFields(v, s, e.Add); err != nil {
			return "", false, err
		}
		changed = true
	}
	if changed {
		if _, ok := parseConfig(v); !ok { // defensive: never write a broken config
			return "", false, fmt.Errorf("fields: rewritten value no longer parses")
		}
	}
	return v, changed, nil
}

// memberRange returns the bytes to cut to remove leaf l from its container, together
// with the comma and whitespace that separate it from a neighbour.
func memberRange(s *structured, l leaf) (int, int) {
	c := s.Containers[l.Container]
	m, n := l.Member, len(c.Members)
	switch {
	case n == 1:
		return c.Open + 1, c.Close
	case m < n-1:
		return c.Members[m].Start, c.Members[m+1].Start
	default:
		return c.Members[m-1].End, c.Members[m].End
	}
}

// addFields appends fields to the root object of v, copying the separator and
// "key: value" spacing of orig (the value as it was before this save).
func addFields(v string, orig *structured, fields []newField) (string, error) {
	cur, ok := parseConfig(v)
	if !ok {
		return "", fmt.Errorf("fields: value no longer parses")
	}
	root := cur.Containers[0]
	if root.Array {
		return "", errorf("Fields can only be added to an object.")
	}
	taken := map[string]bool{}
	for _, m := range root.Members {
		taken[m.Key] = true
	}

	o := orig.Containers[0]
	sep, colon, tail := "", ":", ""
	if len(o.Members) > 0 {
		first, last := o.Members[0], o.Members[len(o.Members)-1]
		sep = orig.value[o.Open+1 : first.Start]
		colon = orig.value[first.KeyEnd:first.ValStart]
		tail = orig.value[last.End:o.Close]
	}
	var b strings.Builder
	for i, f := range fields {
		if taken[f.Name] {
			return "", errorf("Field " + f.Name + " already exists.")
		}
		taken[f.Name] = true
		if i > 0 || len(root.Members) > 0 {
			b.WriteString(",")
		}
		b.WriteString(sep + jsonString(f.Name) + colon + jsonString(f.Value))
	}
	if len(root.Members) > 0 {
		at := root.Members[len(root.Members)-1].End
		return v[:at] + b.String() + v[at:], nil
	}
	return v[:root.Open+1] + b.String() + tail + v[root.Close:], nil
}

// ---- Fields tab (view and edit pages) ----------------------------------------

// fieldDoc is one structured secret key on the Fields tab. CanAdd is set when its
// root is an object; New holds the "add field" rows of the edit form.
type fieldDoc struct {
	Key     string
	Wrapper string
	Rows    []fieldRow
	CanAdd  bool
	New     []newField
}

// fieldRow is one leaf. ID is unique on the page (for element ids); Leaf is its
// index within the key's leaves, posted back with the edit form.
type fieldRow struct {
	ID      int
	Leaf    int
	Path    string
	Type    leafType
	Value   string
	Deleted bool
}

// buildFieldDocs returns a doc for each value that is a JSON/JS config, sorted by key.
// values must be valid UTF-8 (binary values are left out by the caller).
func buildFieldDocs(values map[string][]byte) []fieldDoc {
	var docs []fieldDoc
	id := 0
	for _, k := range slices.Sorted(maps.Keys(values)) {
		st, ok := parseStructured(string(values[k]))
		if !ok {
			continue
		}
		doc := fieldDoc{Key: k, Wrapper: st.Wrapper, CanAdd: !st.Containers[0].Array}
		if doc.CanAdd {
			doc.New = make([]newField, newKeyRows)
		}
		for i, l := range st.Leaves {
			doc.Rows = append(doc.Rows, fieldRow{ID: id, Leaf: i, Path: l.Path, Type: l.Type, Value: l.Value})
			id++
		}
		docs = append(docs, doc)
	}
	return docs
}

// docKeys returns the secret keys shown on the Fields tab, for audit events.
func docKeys(docs []fieldDoc) []string {
	keys := make([]string, len(docs))
	for i, d := range docs {
		keys[i] = d.Key
	}
	return keys
}

// saveFields applies the Fields edit form: parallel "fk" (secret key), "fi" (leaf
// index) and "fv" (new value) lists; "fd" ("<leaf index>:<secret key>") marks leaves
// to delete; parallel "nk" (secret key), "nn" (field name) and "nv" (value) lists add
// top-level string fields. Only changed configs are rewritten; other keys are
// untouched. Errors re-render the form with the submitted values.
func (h *handlers) saveFields(w http.ResponseWriter, r *http.Request, s *accessible, current *provider.SecretData) {
	page := newEditPage(s, current)
	page.Fields = true
	page.Version = r.PostForm.Get("version") // keep the version the user started from
	page.Docs = buildFieldDocs(textValues(current.Values))
	retry := func(err error) {
		_, msg, known := describeErr(err)
		if !known {
			h.log.ErrorContext(r.Context(), "fields save failed", "path", r.URL.Path, "err", err)
		}
		h.render(w, r, http.StatusOK, "secret_edit", pageData{Nav: "home", Data: page, Flash: &flash{Kind: "error", Msg: msg}})
	}
	invalid := func() {
		h.done(w, r, "/secrets/"+idStr(s.Row.ID)+"/edit?view=fields", "", errorf("Invalid form."))
	}

	edits := map[string]*fieldEdit{}
	edit := func(k string) *fieldEdit {
		if edits[k] == nil {
			edits[k] = &fieldEdit{Values: map[int]string{}, Delete: map[int]bool{}}
		}
		return edits[k]
	}
	keys, idx, vals := r.PostForm["fk"], r.PostForm["fi"], r.PostForm["fv"]
	if len(keys) != len(idx) || len(keys) != len(vals) {
		invalid()
		return
	}
	for i, k := range keys {
		n, err := strconv.Atoi(idx[i])
		if err != nil {
			invalid()
			return
		}
		edit(k).Values[n] = strings.ReplaceAll(vals[i], "\r\n", "\n")
	}
	for _, d := range r.PostForm["fd"] {
		n, k, ok := strings.Cut(d, ":")
		i, err := strconv.Atoi(n)
		if !ok || err != nil {
			invalid()
			return
		}
		edit(k).Delete[i] = true
	}
	newKeys, names, newVals := r.PostForm["nk"], r.PostForm["nn"], r.PostForm["nv"]
	if len(newKeys) != len(names) || len(newKeys) != len(newVals) {
		invalid()
		return
	}
	typed := map[string][]newField{}
	var missingName bool
	for i, k := range newKeys {
		f := newField{Name: strings.TrimSpace(names[i]), Value: strings.ReplaceAll(newVals[i], "\r\n", "\n")}
		typed[k] = append(typed[k], f)
		switch {
		case f.Name != "":
			edit(k).Add = append(edit(k).Add, f)
		case f.Value != "":
			missingName = true
		}
	}

	for d := range page.Docs { // show what the user typed if the form comes back
		doc := &page.Docs[d]
		e := edits[doc.Key]
		for i, row := range doc.Rows {
			if e == nil {
				break
			}
			if v, ok := e.Values[row.Leaf]; ok {
				doc.Rows[i].Value = v
			}
			doc.Rows[i].Deleted = e.Delete[row.Leaf]
		}
		if t := typed[doc.Key]; doc.CanAdd && len(t) > 0 {
			doc.New = t
		}
	}
	if page.Version != current.Version {
		retry(provider.ErrConflict)
		return
	}
	if missingName {
		retry(errorf("A new field has a value but no name."))
		return
	}

	next := maps.Clone(current.Values)
	var changed []string
	for _, k := range slices.Sorted(maps.Keys(edits)) {
		old, exists := current.Values[k]
		st, ok := parseStructured(string(old))
		if !exists || !ok {
			retry(errorf("Key " + k + " is no longer a JSON/JS config; reload the page."))
			return
		}
		v, diff, err := applyFields(string(old), st, *edits[k])
		if err != nil {
			retry(err)
			return
		}
		if diff {
			next[k] = []byte(v)
			changed = append(changed, k)
		}
	}
	if len(changed) == 0 {
		h.done(w, r, "/secrets/"+idStr(s.Row.ID)+"?view=fields", "No changes.", nil)
		return
	}
	if err := s.Provider.Update(r.Context(), s.Ref, &provider.SecretData{Values: next, Version: page.Version}); err != nil {
		retry(err)
		return
	}
	h.saved(w, r, s, current, changed, nil, nil, true)
}

// textValues returns the values that are valid UTF-8.
func textValues(values map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(values))
	for k, v := range values {
		if utf8.Valid(v) {
			out[k] = v
		}
	}
	return out
}
