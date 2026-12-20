package l7

import (
	"embed"
	"encoding/json"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/cybericebox/laboratory/internal/deviceaccess/wire"
)

// The viewer is noVNC (@novnc/novnc 1.7.0, MPL-2.0 for its core, MIT for pako; the files of vncassets/novnc are the ones of the npm package,
// unmodified, and vncassets/novnc/SHA256SUMS pins every one of them: TestNoVNCFilesAreThePinnedOnes). The page code (vnc.js, vnc.css) is ours.
// Like the terminal, everything is served by the proxy from files embedded in the binary: the page loads nothing from another host.
//
//go:embed vncassets
var vncFS embed.FS

// vncAssetTypes maps the extension of a file that may be served to its type; nothing else of the embedded tree is reachable (the licences and
// the list of sums stay in the binary).
var vncAssetTypes = map[string]string{
	".js":  javascriptType,
	".css": "text/css; charset=utf-8",
}

// javascriptType is the content type of a script of the terminal and of the screen.
const javascriptType = "text/javascript; charset=utf-8"

func serveVNCAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := path.Clean(strings.TrimPrefix(r.URL.Path, "/assets/"))
	typ, ok := vncAssetTypes[path.Ext(name)]
	if !ok || strings.Contains(name, "..") || !fs.ValidPath(name) {
		http.NotFound(w, r)
		return
	}
	body, err := vncFS.ReadFile("vncassets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", typ)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	_, _ = w.Write(body)
}

// vncText is the text of the page in one language.
type vncText struct {
	Lang       string            `json:"-"`
	Title      string            `json:"-"`
	Again      string            `json:"-"`
	Connecting string            `json:"connecting"`
	Connected  string            `json:"connected"`
	Ended      string            `json:"ended"`
	CtrlAltDel string            `json:"ctrlAltDel"`
	Fullscreen string            `json:"fullscreen"`
	Clipboard  string            `json:"clipboard"`
	ClipHint   string            `json:"clipHint"`
	ToGuest    string            `json:"toGuest"`
	TypeKeys   string            `json:"typeKeys"`
	AgentBoth  string            `json:"agentBoth"`
	AgentNone  string            `json:"agentNone"`
	AgentWait  string            `json:"agentWait"`
	Close      string            `json:"close"`
	ViewOnly   string            `json:"viewOnly"`
	Reasons    map[string]string `json:"reasons"`
}

var vncUK = vncText{
	Lang: "uk", Title: "Екран", Again: "Підключитися знову",
	Connecting: "Зʼєднуємо…", Connected: "Підключено", Ended: "Сеанс завершено",
	CtrlAltDel: "Ctrl+Alt+Del", Fullscreen: "На весь екран", Clipboard: "Буфер обміну", ViewOnly: "Лише перегляд", Close: "Закрити",
	ClipHint: "Текст, який гість копіює, зʼявляється тут і в буфері браузера. Щоб передати текст у гостя, вставте його сюди.",
	ToGuest:  "Передати в буфер гостя", TypeKeys: "Надрукувати натисканнями клавіш",
	AgentBoth: "Буфер обміну: в обидва боки",
	AgentNone: "Агента буфера обміну в гості немає: працює лише друк натисканнями клавіш у гостя",
	AgentWait: "Буфер обміну: перевіряємо…",
	Reasons: map[string]string{
		"exit":               "Екран гостя закрився: машину зупинено.",
		"client":             "Зʼєднання закрито.",
		"idle":               "Сеанс закрито через неактивність.",
		"lifetime":           "Сеанс досяг максимальної тривалості.",
		"access-lost":        "Доступ до лабораторії втрачено.",
		wire.CodeLimit:       "Забагато відкритих екранів.",
		wire.CodeDisabled:    "Для цього пристрою екран вимкнено.",
		wire.CodeNotFound:    "Пристрій зараз недоступний.",
		wire.CodeUnavailable: "Екран тимчасово недоступний. Спробуйте за хвилину.",
		"stalled":            "Сеанс закрито: сторінка не встигає за зображенням.",
		"shutdown":           "Сервіс перезапускається.",
		wire.ReasonError:     "Сталася помилка зʼєднання.",
		wire.ReasonRefused:   "Екран недоступний.",
		wire.CodeBadRequest:  "Сталася помилка зʼєднання.",
	},
}

var vncEN = vncText{
	Lang: "en", Title: "Screen", Again: "Reconnect",
	Connecting: "Connecting…", Connected: "Connected", Ended: "Session ended",
	CtrlAltDel: "Ctrl+Alt+Del", Fullscreen: "Full screen", Clipboard: "Clipboard", ViewOnly: "View only", Close: "Close",
	ClipHint: "Text the guest copies appears here and in the clipboard of the browser. To send text to the guest, paste it here.",
	ToGuest:  "Send to the guest clipboard", TypeKeys: "Type as key presses",
	AgentBoth: "Clipboard: both ways",
	AgentNone: "No clipboard agent in the guest: only typing as key presses reaches it",
	AgentWait: "Clipboard: checking…",
	Reasons: map[string]string{
		"exit":               "The screen of the guest closed: the machine has stopped.",
		"client":             "The connection was closed.",
		"idle":               "The session was closed because it was idle.",
		"lifetime":           "The session reached its maximum length.",
		"access-lost":        "Access to the lab was lost.",
		wire.CodeLimit:       "Too many screens are open.",
		wire.CodeDisabled:    "The screen is turned off for this device.",
		wire.CodeNotFound:    "The device is not available right now.",
		wire.CodeUnavailable: "The screen is temporarily unavailable. Try again in a minute.",
		"stalled":            "The session was closed: the page cannot keep up with the picture.",
		"shutdown":           "The service is restarting.",
		wire.ReasonError:     "A connection error occurred.",
		wire.ReasonRefused:   "The screen is not available.",
		wire.CodeBadRequest:  "A connection error occurred.",
	},
}

func pickVNCText(acceptLanguage string) vncText {
	card := pickCard(acceptLanguage, page{uk: cardText{lang: "uk"}, en: cardText{lang: "en"}})
	if card.lang == "en" {
		return vncEN
	}
	return vncUK
}

var vncTmpl = template.Must(template.New("vnc").Parse(`<!doctype html>
<html lang="{{.T.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex">
<title>{{.T.Title}}</title>
<link rel="stylesheet" href="/assets/vnc.css">
</head>
<body>
<div id="app">
  <header>
    <h1>{{.T.Title}}</h1>
    <span id="target">{{.Lab}} / {{.Device}}</span>
    <span id="status"></span>
    <span class="bar">
      <button id="cad" type="button">{{.T.CtrlAltDel}}</button>
      <button id="clip" type="button">{{.T.Clipboard}}</button>
      <button id="view" type="button" aria-pressed="false">{{.T.ViewOnly}}</button>
      <button id="full" type="button">{{.T.Fullscreen}}</button>
    </span>
  </header>
  <div id="screen"></div>
  <aside id="panel" hidden>
    <p id="agent" role="status">{{.T.AgentWait}}</p>
    <p>{{.T.ClipHint}}</p>
    <textarea id="cliptext" rows="6" spellcheck="false"></textarea>
    <div><button id="toguest" type="button">{{.T.ToGuest}}</button> <button id="typekeys" type="button">{{.T.TypeKeys}}</button> <button id="closepanel" type="button">{{.T.Close}}</button></div>
  </aside>
</div>
<div id="over" role="alertdialog" aria-labelledby="over-text"><div><p id="over-text"></p><button id="again" type="button">{{.T.Again}}</button></div></div>
<script type="application/json" id="i18n">{{.I18N}}</script>
<script type="application/json" id="session">{{.Session}}</script>
<script type="module" src="/assets/vnc.js"></script>
</body>
</html>
`))

// serveVNCPage answers with the screen page. token is the session token the page opens its WebSocket with; it is in a JSON data block that
// the bundled script reads (nothing is executed inline, so the script-src of the page stays 'self').
func serveVNCPage(w http.ResponseWriter, r *http.Request, tg terminalTarget, token string) {
	t := pickVNCText(r.Header.Get("Accept-Language"))
	raw, _ := json.Marshal(t)
	sess, _ := json.Marshal(struct {
		Token string `json:"token"`
	}{token})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = vncTmpl.Execute(w, struct {
		T       vncText
		Lab     string
		Device  string
		I18N    template.JS
		Session template.JS
	}{t, tg.lab, tg.device, template.JS(raw), template.JS(sess)})
}
