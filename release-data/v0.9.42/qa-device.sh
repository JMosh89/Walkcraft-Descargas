#!/usr/bin/env bash
# Run only on a fresh, disposable API 35 Google APIs AVD. No account or network is needed.
set -euo pipefail
[[ $# == 2 ]] || { echo "Usage: $0 baseline.apk candidate.apk" >&2; exit 2; }
baseline=$1 candidate=$2 package=live.gymcraft.walk
component="$package/.MainActivity"
cert=e837bda754eae6ec565e29378a5b858c368f4b8629d23a1e166aa80e3fe9414e
baseline_sha=abf45f1870137450725eddbb701b417237ef24fae5151fca2f4762b6efe0abeb
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android SDK required}}
bt="$sdk/build-tools/35.0.0"
export LC_ALL=C
test -x "$bt/apksigner" && test -x "$bt/aapt"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
fail() { echo "Android QA failed: $*" >&2; exit 1; }
trap 'echo "Android QA stopped at line $LINENO" >&2' ERR
d() { adb shell "$@" | tr -d '\r'; }
observe() {
  local answer
  for attempt in 1 2 3 4; do
    if answer=$(timeout 7 adb shell "$@" 2>/dev/null); then
      printf '%s\n' "$answer" | tr -d '\r'
      return
    fi
    sleep 1
  done
  return 1
}
wait_for() {
  local limit=$1; shift
  local end=$((SECONDS + limit))
  until "$@"; do (( SECONDS < end )) || fail "timed out waiting for $*"; sleep 1; done
}
hash() { sha256sum -- "$1" | cut -d' ' -f1; }
verify_apk() {
  local file=$1 version=$2 code=$3 signers
  "$bt/apksigner" verify --verbose --print-certs "$file" > "$scratch/cert"
  signers=$(sed -nE 's/^Signer #[0-9]+ certificate SHA-256 digest: ([[:xdigit:]]+)$/\1/p' "$scratch/cert")
  if [[ "$signers" != "$cert" ]]; then
    cat "$scratch/cert" >&2
    fail "signing certificate $file"
  fi
  "$bt/aapt" dump badging "$file" > "$scratch/badging"
  grep -Fq "package: name='$package' versionCode='$code' versionName='$version'" "$scratch/badging" || fail "package/version $file"
}
[[ $(hash "$baseline") == "$baseline_sha" ]] || fail "baseline SHA-256"
candidate_sha=$(hash "$candidate")
if [[ -f start.json ]]; then
  [[ "$candidate_sha" == "$(jq -er '.output.sha256' start.json)" ]] || fail "candidate SHA-256"
fi
verify_apk "$baseline" 0.9.41 72
verify_apk "$candidate" 0.9.42 73
[[ $(adb get-serialno) == emulator-* && ( $(d getprop ro.kernel.qemu) == 1 || $(d getprop ro.boot.qemu) == 1 ) && $(d getprop ro.build.version.sdk) == 35 ]] || fail "not the disposable API 35 AVD"
[[ -z $(d pm list packages "$package") ]] || fail "existing Walkcraft installation"
root_ready() {
  if [[ $(observe id -u) == 0 ]]; then return 0; fi
  timeout 8 adb root || true
  return 1
}
wait_for 50 root_ready
[[ $(observe id -u) == 0 ]] || fail "test AVD requires root for private-data and network isolation"
install_verified() {
  local file=$1 digest=$2 reply path
  for attempt in 1 2 3; do
    if reply=$(timeout 110 adb install --no-streaming -r "$file" 2>&1); then
      printf '%s\n' "$reply"
      return
    fi
    printf '%s\n' "$reply" >&2
    if [[ "$reply" == *'INSTALL_FAILED_'* || "$reply" == *'INSTALL_PARSE_FAILED_'* ]]; then
      fail "Android rejected $file"
    fi
    timeout 45 adb wait-for-device || continue
    path=$(observe pm path "$package" | sed -n 's/^package://p')
    if [[ -n "$path" && "$path" != *$'\n'* && $(observe sha256sum "$path" | cut -d' ' -f1) == "$digest" ]]; then
      printf 'Verified installed bytes of %s after transport interruption.\n' "$file"
      return
    fi
  done
  fail "unable to install $file"
}
install_verified "$baseline" "$baseline_sha"
app_uid=$(d cmd package list packages -U "$package" | sed -nE "s/^package:live\.gymcraft\.walk uid:([0-9]+)$/\1/p")
[[ $app_uid =~ ^[0-9]+$ ]] || fail "missing package UID"
for firewall in iptables ip6tables; do
  d "$firewall" -w -I OUTPUT -m owner --uid-owner "$app_uid" -j REJECT >/dev/null
  d "$firewall" -w -C OUTPUT -m owner --uid-owner "$app_uid" -j REJECT >/dev/null
done
# WebView requests are made on behalf of this offline application. No live account is opened.
d cmd connectivity airplane-mode enable >/dev/null
d svc wifi disable
d svc data disable
d svc power stayon false
d settings put system screen_off_timeout 180000
d settings put secure screensaver_enabled 0
d settings put secure doze_always_on 0
d input keyevent KEYCODE_WAKEUP
d wm dismiss-keyguard
focused() { observe dumpsys window > "$scratch/window" && grep -E "mCurrentFocus=Window\{[^}]* live\.gymcraft\.walk/" "$scratch/window" >/dev/null; }
awake() { observe dumpsys power > "$scratch/power" && grep -Eq 'mWakefulness=Awake([[:space:]]|$)' "$scratch/power"; }
asleep() { observe dumpsys power > "$scratch/power" && grep -Eq 'mWakefulness=Asleep([[:space:]]|$)' "$scratch/power"; }
start_game() {
  d input keyevent KEYCODE_WAKEUP
  wait_for 20 awake
  d wm dismiss-keyguard
  d am start -W -n "$component" > "$scratch/start"
  grep -q 'Status: ok' "$scratch/start" || fail "Activity start"
  wait_for 35 focused
  [[ -n $(d pidof "$package") ]] || fail "app process"
}
first_install() { d dumpsys package "$package" | sed -n 's/^[[:space:]]*firstInstallTime=//p' | sed -n '1p'; }
start_game
initial=$(first_install)
[[ -n "$initial" ]] || fail "missing firstInstallTime"
marker="/data/user/0/$package/.walkcraft-update-verification"
token="walkcraft-$(date +%s)-$RANDOM"
d "printf '%s' '$token' > '$marker' && chown '$app_uid:$app_uid' '$marker'"
install_verified "$candidate" "$candidate_sha"
[[ $(first_install) == "$initial" && $(d cat "$marker") == "$token" ]] || fail "lost install time or application data"
installed=$(d pm path "$package" | sed -n 's/^package://p')
[[ -n $installed && $installed != *$'\n'* ]] || fail "installed APK path"
[[ $(observe sha256sum "$installed" | cut -d' ' -f1) == "$candidate_sha" ]] || fail "installed bytes"
start_game
# Accept the bit from the focused Window's LayoutParams, or the matching active display holder.
keeps_screen() {
  focused && python3 - "$scratch/window" <<'PY'
import re,sys
s=open(sys.argv[1]).read()
focus=re.search(r'mCurrentFocus=Window\{([^ }]+) [^}]*live\.gymcraft\.walk/',s)
if not focus: sys.exit(1)
wid=re.escape(focus[1])
holder=re.search(r'mHoldScreenWindow=Window\{'+wid+r'\s',s)
window=re.search(r'^\s*Window #\d+ Window\{'+wid+r'\s.*?(?=^\s*Window #\d+ Window\{|\Z)',s,re.M|re.S)
flags=re.findall(r'\bfl=([^}\n]+)',window[0]) if window else []
symbol=any('KEEP_SCREEN_ON' in value for value in flags)
numeric=any(re.fullmatch(r'(?:0x)?[0-9a-fA-F]+',value.strip()) and int(value.strip(),16)&0x80 for value in flags)
sys.exit(0 if holder or symbol or numeric else 1)
PY
}
wait_for 25 keeps_screen
d settings put system screen_off_timeout 8000
d input keyevent KEYCODE_HOME
wait_for 90 asleep
echo "PASS Home released the screen and Android slept after its timeout."
d input keyevent KEYCODE_WAKEUP
d wm dismiss-keyguard
start_game
wait_for 25 keeps_screen
# Exceed both the configured timeout and Android's own minimum for this AVD.
floor_ms=$(d dumpsys power | sed -nE 's/.*mMinimumScreenOffTimeoutConfig=([0-9]+).*/\1/p' | sed -n '1p')
[[ $floor_ms =~ ^[0-9]+$ && $floor_ms -le 90000 ]] || fail "unexpected minimum screen timeout"
sleep $(( (floor_ms > 8000 ? floor_ms : 8000) / 1000 + 5 ))
awake && keeps_screen || fail "foreground app failed to keep screen awake"
d input keyevent KEYCODE_SLEEP
wait_for 20 asleep
d input keyevent KEYCODE_WAKEUP
d wm dismiss-keyguard
start_game
wait_for 25 keeps_screen
[[ $(d cat "$marker") == "$token" ]] || fail "application data after wake"
# Optional UI observation. Never dismiss onboarding or guess coordinates.
ui_tree() {
  d rm -f /data/local/tmp/walkcraft-qa-window.xml >/dev/null
  timeout 12s adb shell uiautomator dump /data/local/tmp/walkcraft-qa-window.xml > "$scratch/uidump" 2>&1 &&
    adb exec-out cat /data/local/tmp/walkcraft-qa-window.xml > "$scratch/ui.xml" &&
    [[ -s "$scratch/ui.xml" ]]
}
ui_probe() {
  python3 - "$scratch/ui.xml" "$1" <<'PY'
import re,sys,xml.etree.ElementTree as ET
nodes=[e.attrib for e in ET.parse(sys.argv[1]).iter('node') if e.get('package')=='live.gymcraft.walk']
def labels(n):
    return [n.get('text','').strip().casefold(),n.get('content-desc','').strip().casefold()]
if sys.argv[2]=='status':
    print('WebView visible' if any(n.get('class')=='android.webkit.WebView' for n in nodes) else 'WebView no expuesta en el árbol')
elif sys.argv[2]=='button':
    for n in nodes:
        if 'taller' not in labels(n) or n.get('enabled')!='true' or n.get('visible-to-user')=='false':
            continue
        v=re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]',n.get('bounds',''))
        if v:
            x,y,r,b=map(int,v.groups())
            if r>x and b>y:
                print((r+x)//2,(b+y)//2); break
else:
    sys.exit(0 if any(any('guía del taller' in t or t=='materias primas' for t in labels(n)) for n in nodes) else 1)
PY
}
if ui_tree && status=$(ui_probe status) && point=$(ui_probe button); then
  echo "Android UI: $status."
  if [[ $point =~ ^([0-9]+)\ ([0-9]+)$ ]]; then
    d input tap "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    workshop_seen=false
    for attempt in 1 2 3; do
      sleep 1
      if ui_tree && ui_probe destination; then workshop_seen=true; break; fi
    done
    if "$workshop_seen"; then echo "Android UI: Taller abierto; guía o materias primas visibles."
    else echo "Android UI: se tocó Taller; el destino no quedó confirmado por accesibilidad."; fi
  else echo "Android UI: no hay acceso Taller visible; navegación al Taller sin comprobar."; fi
else echo "Android UI: árbol de accesibilidad indisponible; navegación al Taller sin comprobar."; fi
echo "PASS 0.9.41/72 → 0.9.42/73. Retained install time and private data; screen held in the game and manual sleep/resume worked."
echo "Installed SHA-256 $candidate_sha; certificate $cert"
