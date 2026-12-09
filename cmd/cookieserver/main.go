// Command cookieserver serves a page that asks the browser to store each JWT
// in a directory as a cookie, and reports which cookies the browser sent back.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// session is an application that keeps its token in a cookie and sends the
// browser back to the login when the cookie did not arrive.
type session struct {
	mu     sync.Mutex
	tokens map[string]string
	stats  map[string]*visit
}

type visit struct {
	Logins      int  `json:"logins"`
	WithCookie  int  `json:"app_requests_with_cookie"`
	NoCookie    int  `json:"app_requests_without_cookie"`
	CookieBytes int  `json:"cookie_bytes_set"`
	SignedIn    bool `json:"signed_in"`
}

func (s *session) visit(name string) *visit {
	if s.stats[name] == nil {
		s.stats[name] = &visit{}
	}
	return s.stats[name]
}

func (s *session) register(mux *http.ServeMux) {
	mux.HandleFunc("/login/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		tok, ok := s.tokens[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		s.mu.Lock()
		v := s.visit(name)
		v.Logins++
		v.CookieBytes = len("session") + len(tok)
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: tok, Path: "/app/" + name, HttpOnly: true})
		http.Redirect(w, r, "/app/"+name, http.StatusFound)
	})
	mux.HandleFunc("/app/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if _, known := s.tokens[name]; !known {
			http.NotFound(w, r)
			return
		}
		c, err := r.Cookie("session")
		s.mu.Lock()
		v := s.visit(name)
		ok := err == nil && c.Value == s.tokens[name]
		if ok {
			v.WithCookie++
			v.SignedIn = true
		} else {
			v.NoCookie++
		}
		s.mu.Unlock()
		if !ok {
			http.Redirect(w, r, "/login/"+name, http.StatusFound)
			return
		}
		fmt.Fprintf(w, "<!doctype html><p id=o>signed in with %s</p>", name)
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := json.NewEncoder(w).Encode(s.stats); err != nil {
			log.Print(err)
		}
	})
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: cookieserver <directory of .jwt files> [directory of session tokens]")
	}
	files, err := filepath.Glob(os.Args[1] + "/*.jwt")
	if err != nil || len(files) == 0 {
		log.Fatalf("no .jwt files in %s", os.Args[1])
	}
	sort.Strings(files)
	mux := http.NewServeMux()
	sess := &session{tokens: map[string]string{}, stats: map[string]*visit{}}
	for _, dir := range os.Args[1:] {
		fs, _ := filepath.Glob(dir + "/*.jwt")
		for _, f := range fs {
			b, err := os.ReadFile(f)
			if err != nil {
				log.Fatal(err)
			}
			sess.tokens[strings.TrimSuffix(filepath.Base(f), ".jwt")] = string(b)
		}
	}
	sess.register(mux)
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			name := strings.NewReplacer(".jwt", "", "-", "").Replace(filepath.Base(f))
			w.Header().Add("Set-Cookie", fmt.Sprintf("%s=%s; Path=/; HttpOnly", name, b))
		}
		// padded cookies whose name=value length is exactly n bytes, to find the cutoff
		for _, n := range []int{4094, 4095, 4096, 4097, 4098} {
			name := fmt.Sprintf("pad%d", n)
			w.Header().Add("Set-Cookie", name+"="+strings.Repeat("x", n-len(name)-1)+"; Path=/; HttpOnly")
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><pre id=o>waiting</pre><script>fetch('/echo').then(r=>r.text()).then(t=>o.textContent=t)</script>`)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		got := map[string]int{}
		for _, c := range r.Cookies() {
			got[c.Name] = len(c.Name) + 1 + len(c.Value) // bytes of name=value
		}
		if err := json.NewEncoder(w).Encode(got); err != nil {
			log.Print(err)
		}
	})
	log.Fatal(http.ListenAndServe("127.0.0.1:18471", mux))
}
