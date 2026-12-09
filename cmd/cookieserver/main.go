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
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: cookieserver <directory of .jwt files>")
	}
	files, err := filepath.Glob(os.Args[1] + "/*.jwt")
	if err != nil || len(files) == 0 {
		log.Fatalf("no .jwt files in %s", os.Args[1])
	}
	sort.Strings(files)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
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
