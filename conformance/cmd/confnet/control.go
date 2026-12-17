package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
)

// serveControl is the API the differ drives confnet with:
//
//	GET    /health
//	POST   /txt        {"name": "_atproto.x.test", "values": ["did=..."]}; null removes
//	POST   /respond    a Response
//	DELETE /respond    ?host= forgets the responses programmed for a host, not the built-in ones
//	GET    /captures   ?drain=1 empties the list after reading it
//	GET    /mail       ?to= filters by recipient; ?drain=1 as above
func (w *world) serveControl(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(rw http.ResponseWriter, r *http.Request) { fmt.Fprintln(rw, "ok") })
	mux.HandleFunc("POST /txt", func(rw http.ResponseWriter, r *http.Request) {
		var in struct {
			Name   string   `json:"name"`
			Values []string `json:"values"`
		}
		if !decode(rw, r, &in) {
			return
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if in.Values == nil {
			delete(w.txts, in.Name)
		} else {
			w.txts[in.Name] = in.Values
		}
	})
	mux.HandleFunc("POST /respond", func(rw http.ResponseWriter, r *http.Request) {
		var in Response
		if !decode(rw, r, &in) {
			return
		}
		if in.Status == 0 {
			in.Status = 200
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		w.responses = append(w.responses, in)
	})
	mux.HandleFunc("DELETE /respond", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.responses = slices.DeleteFunc(w.responses, func(x Response) bool { return !x.builtin && x.Host == r.URL.Query().Get("host") })
	})
	mux.HandleFunc("GET /captures", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		encode(rw, w.captures)
		if r.URL.Query().Has("drain") {
			w.captures = nil
		}
	})
	mux.HandleFunc("GET /mail", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		to := r.URL.Query().Get("to")
		want := func(m Mail) bool { return to == "" || slices.Contains(m.To, to) }
		out := []Mail{}
		for _, m := range w.mails {
			if want(m) {
				out = append(out, m)
			}
		}
		encode(rw, out)
		if r.URL.Query().Has("drain") {
			w.mails = slices.DeleteFunc(w.mails, want)
		}
	})
	return http.ListenAndServe(addr, mux)
}

func decode(rw http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		http.Error(rw, fmt.Sprintf("%v: %v", errBadRequest, err), http.StatusBadRequest)
		return false
	}
	return true
}

func encode(rw http.ResponseWriter, v any) {
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(v)
}
