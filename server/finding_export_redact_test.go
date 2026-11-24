package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"sudex/db"
)

func TestRedactHTTPHead(t *testing.T) {
	head := "GET /cb?code=1&access_token=SECRETQ HTTP/1.1\r\n" +
		"Host: app.test\r\n" +
		"Authorization: Bearer SECRETA\r\n" +
		"Proxy-Authorization: SECRETP\r\n" +
		"cookie: sid=SECRETC1; theme=SECRETC2\r\n" +
		"X-Api-Key: SECRETK\r\n" +
		"X-Goog-Api-Key: SECRETG\r\n" +
		"X-CSRF-Token: SECRETT\r\n" +
		"X-Long-Token: SECRETF1\r\n  SECRETF2\r\n" +
		"Referer: https://user:SECRETU@app.test/?id=7&api_key=SECRETR\r\n" +
		"Sec-WebSocket-Key: public\r\n" +
		"X-Note: plain\r\n folded plain\r\n"
	got := redactHTTPHead(head)
	if strings.Contains(got, "SECRET") {
		t.Errorf("secret survived:\n%s", got)
	}
	for _, want := range []string{
		"GET /cb?code=1&access_token=[REDACTED] HTTP/1.1\r\n", "Host: app.test\r\n", "Authorization: Bearer [REDACTED]\r\n",
		"cookie: sid=[REDACTED]; theme=[REDACTED]\r\n", "X-Api-Key: [REDACTED]\r\n", "?id=7&api_key=[REDACTED]\r\n",
		"Sec-WebSocket-Key: public\r\n", "X-Note: plain\r\n folded plain\r\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	resp := redactHTTPHead("HTTP/1.1 302 Found\nSet-Cookie: s=SECRET; HttpOnly; SameSite=Lax\nSet-Cookie: bare\nLocation: /in#id_token=SECRET&x=1\nWWW-Authenticate: Basic realm=a")
	want := "HTTP/1.1 302 Found\nSet-Cookie: s=[REDACTED]; HttpOnly; SameSite=Lax\nSet-Cookie: [REDACTED]\nLocation: /in#id_token=[REDACTED]&x=1\nWWW-Authenticate: Basic realm=a"
	if resp != want {
		t.Errorf("got\n%s\nwant\n%s", resp, want)
	}
	if redactHTTPHead("") != "" {
		t.Error("empty head changed")
	}
}

// The tested parameter is the evidence: names that merely look sensitive must
// survive, or the export stops proving the finding.
func TestRedactExportURLKeepsTestedParameters(t *testing.T) {
	for _, raw := range []string{
		"http://a.test/?key=' OR 1=1--&password=x&id=2", "http://a.test/p?tokenizer=bert", "http://a.test/a@b",
	} {
		if got := redactExportURL(raw); got != raw {
			t.Errorf("%q became %q", raw, got)
		}
	}
	if got := redactExportURL("http://a.test/p;jsessionid=AB12?x=1&token=zz"); got != "http://a.test/p;jsessionid=[REDACTED]?x=1&token=[REDACTED]" {
		t.Error(got)
	}
}

func TestFindingsExportHidesSecretsByDefault(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, "secret", []byte("response body"))
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET url='http://evidence.local/?access_token=SECRETQ' WHERE id='secret'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchange_bodies SET req_head=?, resp_head=? WHERE id='secret'`,
		"POST /?access_token=SECRETQ HTTP/1.1\r\nCookie: sid=SECRETC\r\nAuthorization: Bearer SECRETA", "HTTP/1.1 200 OK\r\nSet-Cookie: s=SECRETS; HttpOnly"); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	w := req("POST", base, `{"traffic_refs":[{"traffic_id":"secret","role":"proof"}]}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var list db.FindingTraffic
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	export := func(format, extra string) []byte {
		t.Helper()
		w := req("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=%s%s", f.FindingID, format, extra), "")
		if w.Code != 200 {
			t.Fatal(format, w.Code, w.Body)
		}
		if format != "md-zip" {
			return w.Body.Bytes()
		}
		archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		var all bytes.Buffer
		for _, entry := range archive.File {
			r, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&all, "\n== %s\n", entry.Name)
			if _, err = io.Copy(&all, r); err != nil {
				t.Fatal(err)
			}
			r.Close()
		}
		return all.Bytes()
	}
	for _, format := range []string{"md-single", "md-zip", "csv", "json"} {
		for _, extra := range []string{"", "&include_secrets=true", "&include_secrets=0"} {
			if out := export(format, extra); bytes.Contains(out, []byte("SECRET")) {
				t.Errorf("%s%s leaks a secret:\n%s", format, extra, out)
			}
		}
	}
	zipped := string(export("md-zip", ""))
	for _, want := range []string{"Cookie: sid=[REDACTED]", "Authorization: Bearer [REDACTED]", "Set-Cookie: s=[REDACTED]; HttpOnly", "response body", "== README.txt", "manifest.json"} {
		if !strings.Contains(zipped, want) {
			t.Errorf("redacted zip lost %q", want)
		}
	}
	full := string(export("md-zip", "&include_secrets=1"))
	for _, want := range []string{"SECRETQ", "SECRETC", "SECRETA", "SECRETS"} {
		if !strings.Contains(full, want) {
			t.Errorf("explicit opt-out lost %q", want)
		}
	}
	if strings.Contains(full, "README.txt") {
		t.Error("unredacted export claims to be redacted")
	}
	// The stored evidence keeps the original heads.
	if w = req("GET", fmt.Sprintf("%s/%d", base, list.Bindings[0].ID), ""); w.Code != 200 || !strings.Contains(w.Body.String(), "SECRETC") {
		t.Fatal("export altered stored evidence", w.Code, w.Body)
	}
}

// Another task's assets must never be counted in this task's report.
func TestReportCountsOnlyItsOwnAssets(t *testing.T) {
	s, _, req := trafficEvidenceServer(t)
	other, err := s.m.CreateTask("other client", "secret engagement", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mine, err := s.m.CreateTask("this client", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, task := range []*Task{other, mine} {
			var id int64
			fmt.Sscan(task.ID, &id)
			_, _ = s.m.Assets().DeleteByTaskID(id)
			_ = s.m.pg.DeleteTask(id)
		}
	})
	for i, task := range []*Task{other, other, mine} {
		var id int64
		fmt.Sscan(task.ID, &id)
		if _, err := s.m.Assets().UpsertIP(db.UpsertIPReq{IP: fmt.Sprintf("198.51.100.%d", 10+i), TaskID: id}); err != nil {
			t.Fatal(err)
		}
	}
	w := req("GET", "/api/report?task="+mine.ID, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "- Assets: ip 1\n") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "- Findings: **0**\n") {
		t.Fatalf("%s", w.Body)
	}
}
