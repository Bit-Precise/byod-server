package byodserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestGlobalUserAPIDoesNotShadowParticipantResetCompletion(t *testing.T) {
	s, err := NewService("https://exam.cs.ac.cn", "https://source.example", []byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	path := "/admin/api/exams/2be7cc4d-bdf2-4625-a2b5-80b73972069b/participants/T_itgMK4jQRSpSrwcFJ4x3c0/reset-completion"
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, nil)
		if s.globalUserAPI(w, r, User{ID: "admin-1", PlatformAdmin: true, Enabled: true}) {
			t.Fatalf("globalUserAPI intercepted %s %s with %d", method, path, w.Code)
		}
	}
	unknown := httptest.NewRecorder()
	if !s.globalUserAPI(unknown, httptest.NewRequest(http.MethodPost, "/admin/api/exams/2be7cc4d-bdf2-4625-a2b5-80b73972069b/participants/T_itgMK4jQRSpSrwcFJ4x3c0/other", nil), User{ID: "admin-1", PlatformAdmin: true, Enabled: true}) || unknown.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for unknown participant subroute, got %d", unknown.Code)
	}
}

func TestParseUserPagination(t *testing.T) {
	tests := []struct {
		name                   string
		query                  string
		page, pageSize, offset int
	}{
		{name: "defaults", query: "", page: 1, pageSize: 50, offset: 0},
		{name: "page based", query: "page=3&page_size=25", page: 3, pageSize: 25, offset: 50},
		{name: "legacy limit offset", query: "limit=20&offset=41", page: 3, pageSize: 20, offset: 41},
		{name: "invalid values use defaults", query: "page=0&page_size=101", page: 1, pageSize: 50, offset: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := parseUserPagination(mustParseQuery(t, test.query))
			if got.Page != test.page || got.PageSize != test.pageSize || got.Offset != test.offset {
				t.Fatalf("parseUserPagination(%q) = %+v, want page=%d page_size=%d offset=%d", test.query, got, test.page, test.pageSize, test.offset)
			}
		})
	}
}

func mustParseQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	values, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatal(err)
	}
	return values
}
