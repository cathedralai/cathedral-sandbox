#!/bin/bash
# M-S, one cold start inside the container (run as root; the desktop runs as uid 10001).
# Sway headless + pixman, wayvnc, first VNC frame; then Chromium loads a local page that
# scrolls itself, and we sample CPU, memory and VNC update rate while it scrolls.
# Prints one JSON line. HOST_T0 is the host's epoch just before `docker run`.
set -u
RT=/tmp/rt
mkdir -p "$RT" && chown user "$RT" && chmod 700 "$RT"
as_user() {
  runuser -u user -- env -i HOME=/home/user USER=user PATH=/usr/local/bin:/usr/bin:/bin \
    XDG_RUNTIME_DIR=$RT LANG=C.UTF-8 WAYLAND_DISPLAY=wayland-1 SWAYSOCK=${SWAYSOCK:-} "$@"
}
now() { date +%s.%N; }
HZ=$(getconf CLK_TCK)
ticks() { local t=0 p; for p in "$@"; do t=$((t + $(awk '{print $14+$15}' /proc/$p/stat 2>/dev/null || echo 0))); done; echo $t; }
rss_kb() { local t=0 p; for p in "$@"; do t=$((t + $(awk '/VmRSS/{print $2}' /proc/$p/status 2>/dev/null || echo 0))); done; echo $t; }
pct() { awk -v a="$1" -v b="$2" -v hz="$HZ" -v s="$3" 'BEGIN{printf "%.1f",(b-a)/hz/s*100}'; }
title() { as_user swaymsg -t get_tree 2>/dev/null | python3 -c 'import json,sys
def walk(n):
    if n.get("app_id")=="chromium" or (n.get("window_properties") or {}).get("class")=="Chromium": print(n.get("name") or ""); return True
    return any(walk(c) for c in n.get("nodes",[])+n.get("floating_nodes",[]))
try: walk(json.load(sys.stdin))
except ValueError: pass'; }

t0=$(now)
runuser -u user -- env -i HOME=/home/user USER=user PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=$RT \
  LANG=C.UTF-8 WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 sway > /tmp/sway.log 2>&1 &
for _ in $(seq 1 400); do [ -S "$RT/wayland-1" ] && break; sleep 0.025; done
t1=$(now)
for _ in $(seq 1 200); do SWAYSOCK=$(ls "$RT"/sway-ipc.*.sock 2>/dev/null | head -1); [ -n "$SWAYSOCK" ] && break; sleep 0.025; done
as_user wayvnc 127.0.0.1 5900 > /tmp/wayvnc.log 2>&1 &
# First PAINTED frame: wayvnc's first update to a new client can be one flat colour before
# its first capture lands (seen on the Mac trial), so keep asking until it has real content.
for _ in $(seq 1 400); do
  python3 -I /usr/local/bin/rfb.py snap 127.0.0.1 5900 /tmp/f1.png > /tmp/f1.txt 2>&1 \
    && [ "$(sed -n 's/.*sampled_colours=\([0-9]*\).*/\1/p' /tmp/f1.txt)" -gt 1 ] 2>/dev/null && break
  sleep 0.025
done
t2=$(now)

SP=$(pgrep -u user -x sway); VP=$(pgrep -u user -x wayvnc)
sleep 2
a=$(ticks $SP $VP); sleep 5; b=$(ticks $SP $VP); idle_cpu=$(pct "$a" "$b" 5)
idle_rss=$(rss_kb $SP $VP $(pgrep -u user -x foot))

# A long local page that scrolls itself every frame and reports progress in its title.
python3 - > /home/user/page.html <<'EOF'
rows = "\n".join(f"<p style='font:16px sans-serif;padding:8px;background:hsl({i*7%360},60%,85%)'>Row {i}: the quick brown fox jumps over the lazy dog.</p>" for i in range(3000))
print(f"""<!doctype html><title>MS-LOADING</title><body>{rows}<script>
addEventListener('load',()=>{{document.title='MS-READY 0';
 (function s(){{scrollBy(0,6);document.title='MS-READY '+Math.round(scrollY);requestAnimationFrame(s)}})()}});
</script></body>""")
EOF
chown user /home/user/page.html
t3=$(now)
as_user chromium --no-sandbox --ozone-platform=wayland --disable-dev-shm-usage --no-first-run \
  --password-store=basic --user-data-dir=/tmp/chr file:///home/user/page.html > /tmp/chromium.log 2>&1 &
t4=""; t5=""
for _ in $(seq 1 1200); do
  n=$(title)
  [ -z "$t4" ] && [ -n "$n" ] && t4=$(now)
  case "$n" in MS-READY*) t5=$(now); break;; esac
  sleep 0.05
done
win_s=$( [ -n "$t4" ] && awk -v a="$t3" -v b="$t4" 'BEGIN{printf "%.2f",b-a}' || echo null)
ready_s=$( [ -n "$t5" ] && awk -v a="$t3" -v b="$t5" 'BEGIN{printf "%.2f",b-a}' || echo null)

scroll_ok=false; fps=null; cpu_sway=null; cpu_vnc=null; cpu_chr=null; rss_all=null
if [ -n "$t5" ]; then
  sleep 2
  CP=$(pgrep -u user -f chromium | tr '\n' ' ')
  y0=$(title | awk '{print $2}')
  ( python3 -I /usr/local/bin/rfb.py watch 127.0.0.1 5900 10 > /tmp/watch.txt 2>&1 ) &
  W=$!
  a1=$(ticks $SP); a2=$(ticks $VP); a3=$(ticks $CP)
  sleep 10
  b1=$(ticks $SP); b2=$(ticks $VP); b3=$(ticks $CP)
  wait $W
  y1=$(title | awk '{print $2}')
  [ "${y1:-0}" -gt "${y0:-0}" ] 2>/dev/null && scroll_ok=true
  cpu_sway=$(pct "$a1" "$b1" 10); cpu_vnc=$(pct "$a2" "$b2" 10); cpu_chr=$(pct "$a3" "$b3" 10)
  fps=$(sed -n 's/.*fps=\([0-9.]*\).*/\1/p' /tmp/watch.txt); fps=${fps:-null}
  rss_all=$(rss_kb $SP $VP $CP $(pgrep -u user -x foot))
fi

awk -v h="${HOST_T0:-$t0}" -v t0="$t0" -v t1="$t1" -v t2="$t2" 'BEGIN{printf "{\"container_to_frame_s\":%.2f,\"socket_s\":%.2f,\"first_frame_s\":%.2f,", t2-h, t1-t0, t2-t0}'
printf '"idle_cpu_pct":%s,"idle_rss_kb":%s,"chromium_window_s":%s,"chromium_ready_s":%s,"scroll_ok":%s,"scroll_fps":%s,"scroll_cpu_sway":%s,"scroll_cpu_wayvnc":%s,"scroll_cpu_chromium":%s,"scroll_rss_kb":%s}\n' \
  "$idle_cpu" "$idle_rss" "$win_s" "$ready_s" "$scroll_ok" "$fps" "$cpu_sway" "$cpu_vnc" "$cpu_chr" "$rss_all"
cp /tmp/f1.png /ev/ 2>/dev/null; cp /tmp/*.log /tmp/watch.txt /ev/ 2>/dev/null
as_user grim /ev/scroll.png 2>/dev/null || python3 -I /usr/local/bin/rfb.py snap 127.0.0.1 5900 /ev/scroll.png >/dev/null 2>&1
