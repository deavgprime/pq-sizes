package main

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// dropLarge is a cookie jar that, like Chromium, ignores cookies over 4096 bytes.
type dropLarge struct{ http.CookieJar }

func (d dropLarge) SetCookies(u *url.URL, cs []*http.Cookie) {
	var keep []*http.Cookie
	for _, c := range cs {
		if len(c.Name)+len(c.Value) <= 4096 {
			keep = append(keep, c)
		}
	}
	d.CookieJar.SetCookies(u, keep)
}

func TestSessionLoop(t *testing.T) {
	s := &session{tokens: map[string]string{"small": strings.Repeat("a", 600), "large": strings.Repeat("a", 5000)}, stats: map[string]*visit{}}
	mux := http.NewServeMux()
	s.register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: dropLarge{jar}}

	res, err := c.Get(srv.URL + "/login/small")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if !s.stats["small"].SignedIn || s.stats["small"].Logins != 1 {
		t.Errorf("small token: %+v, want one login and signed in", *s.stats["small"])
	}

	if res, err := c.Get(srv.URL + "/login/large"); err == nil {
		res.Body.Close()
		t.Error("large token: request finished, want a redirect loop")
	}
	if v := s.stats["large"]; v.SignedIn || v.Logins < 2 {
		t.Errorf("large token: %+v, want repeated logins and never signed in", *v)
	}
}
