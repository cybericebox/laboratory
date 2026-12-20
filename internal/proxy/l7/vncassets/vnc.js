// The page of the screen of a vm device. noVNC (./novnc, unmodified) speaks RFB over the WebSocket the proxy opens to the device access service.
// Nothing here is inline in the page: the script-src of the page is 'self'.
import RFB from './novnc/core/rfb.js';

const text = JSON.parse(document.getElementById('i18n').textContent);
const { token } = JSON.parse(document.getElementById('session').textContent);
const SUBPROTOCOL = 'cib.vnc.v1';
const $ = (id) => document.getElementById(id);

const screen = $('screen');
const statusEl = $('status');
let rfb = null;
let ended = false;

function setStatus(s) { statusEl.textContent = s; }

function over(reason) {
  $('over-text').textContent = text.reasons[reason] || text.ended;
  $('over').classList.add('show');
  setStatus(text.ended);
}

function connect() {
  ended = false;
  $('over').classList.remove('show');
  setStatus(text.connecting);
  const url = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws';
  rfb = new RFB(screen, url, { wsProtocols: [SUBPROTOCOL, token], shared: true });
  rfb.scaleViewport = true;
  rfb.resizeSession = false;
  rfb.viewOnly = $('view').getAttribute('aria-pressed') === 'true';
  rfb.addEventListener('connect', () => { setStatus(text.connected); rfb.focus(); });
  rfb.addEventListener('disconnect', (e) => {
    if (ended) return;
    ended = true;
    over(e.detail.clean ? 'client' : 'error');
  });
  // guest -> browser: the clipboard text of the guest goes to the panel and, where the browser allows it, to the clipboard of the browser
  rfb.addEventListener('clipboard', (e) => {
    $('cliptext').value = e.detail.text;
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(e.detail.text).catch(() => {});
  });
}

// browser -> guest: the clipboard of the browser is read when the viewer is entered or focused (the browser may ask once, or refuse: then the
// panel is the way), and sent to the guest when it changed
let lastSent = '';
async function pullBrowserClipboard() {
  if (!rfb || rfb.viewOnly || !navigator.clipboard || !navigator.clipboard.readText) return;
  try {
    const t = await navigator.clipboard.readText();
    if (t && t !== lastSent) { lastSent = t; rfb.clipboardPasteFrom(t); }
  } catch { /* no permission: the panel stays */ }
}
screen.addEventListener('mouseenter', pullBrowserClipboard);
window.addEventListener('focus', pullBrowserClipboard);

$('toguest').addEventListener('click', () => { const t = $('cliptext').value; if (rfb && t) { lastSent = t; rfb.clipboardPasteFrom(t); } });

// "type as key presses": for a guest with no clipboard agent. Host to guest only. The keysym of a character is its code for Latin-1,
// 0x01000000 + code point for the rest; Enter and Tab have their own.
function keysymOf(ch) {
  if (ch === '\n') return 0xff0d;
  if (ch === '\t') return 0xff09;
  const cp = ch.codePointAt(0);
  return cp < 0x100 ? cp : 0x01000000 + cp;
}
$('typekeys').addEventListener('click', async () => {
  const t = $('cliptext').value;
  if (!rfb || rfb.viewOnly || !t) return;
  let n = 0;
  for (const ch of t.replace(/\r\n?/g, '\n')) {
    const k = keysymOf(ch);
    rfb.sendKey(k, null, true);
    rfb.sendKey(k, null, false);
    if (++n % 16 === 0) await new Promise((r) => setTimeout(r, 10));
  }
  rfb.focus();
});

// Whether the guest runs a clipboard agent (the launcher watches the virtio port from outside): asked every few seconds, shown in the panel. Without an
// agent neither direction of the clipboard works, only "type as key presses" does.
async function pollAgent() {
  if (ended) return;
  try {
    const res = await fetch('/state', { headers: { Authorization: 'Bearer ' + token }, cache: 'no-store' });
    if (res.ok) {
      const { clipboard } = await res.json();
      const el = $('agent');
      el.textContent = clipboard === 'connected' ? text.agentBoth : clipboard === 'absent' ? text.agentNone : text.agentWait;
      el.dataset.state = clipboard;
      $('toguest').disabled = clipboard === 'absent';
    }
  } catch { /* the next round asks again */ }
}
setInterval(pollAgent, 10000);
pollAgent();

$('cad').addEventListener('click', () => { if (rfb) { rfb.sendCtrlAltDel(); rfb.focus(); } });
$('clip').addEventListener('click', () => { $('panel').hidden = !$('panel').hidden; });
$('closepanel').addEventListener('click', () => { $('panel').hidden = true; if (rfb) rfb.focus(); });
$('view').addEventListener('click', () => {
  const on = $('view').getAttribute('aria-pressed') !== 'true';
  $('view').setAttribute('aria-pressed', String(on));
  if (rfb) rfb.viewOnly = on;
});
$('full').addEventListener('click', () => {
  if (document.fullscreenElement) document.exitFullscreen(); else document.documentElement.requestFullscreen().catch(() => {});
});
// "Reconnect" reuses the grant the page holds while it is valid; after that the session is over and the device is opened again from the platform.
$('again').addEventListener('click', connect);
window.addEventListener('beforeunload', () => { if (rfb) rfb.disconnect(); });

connect();
