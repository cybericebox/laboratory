package l7

import (
	"net/http/httptest"
	"testing"
)

// The choice made on the platform wins over the browser on every lab page; an unknown value does not count.
func TestLabPages_LanguageOfThePlatform(t *testing.T) {
	for _, tc := range []struct{ name, cookie, browser, want string }{
		{"no choice, no browser language", "", "", "uk"},
		{"no choice follows the browser", "", "en-US,en;q=0.9", "en"},
		{"English chosen, Ukrainian browser", "cib_lang=en", "uk-UA,uk;q=0.9", "en"},
		{"Ukrainian chosen, English browser", "cib_theme=dark; cib_lang=uk", "en-US,en;q=0.9", "uk"},
		{"an unknown value follows the browser", "cib_lang=<b>", "en-US", "en"},
		{"an empty value follows the browser", "cib_lang=", "", "uk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://lab.example.test/", nil)
			if tc.cookie != "" {
				r.Header.Set("Cookie", tc.cookie)
			}
			if tc.browser != "" {
				r.Header.Set("Accept-Language", tc.browser)
			}
			if got := pickCard(r, pageGone).lang; got != tc.want {
				t.Errorf("status page: %q, want %q", got, tc.want)
			}
			if got := pickTerminalText(r).Lang; got != tc.want {
				t.Errorf("terminal: %q, want %q", got, tc.want)
			}
			if got := pickVNCText(r).Lang; got != tc.want {
				t.Errorf("screen: %q, want %q", got, tc.want)
			}
		})
	}
}
