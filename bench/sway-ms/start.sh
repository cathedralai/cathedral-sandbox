#!/bin/bash
# Start Sway headless as an unprivileged user, then wayvnc on localhost, then noVNC on :6080.
set -u
RT=/tmp/rt
mkdir -p "$RT" && chown user "$RT" && chmod 700 "$RT"
as_user() {
  runuser -u user -- env -i HOME=/home/user USER=user PATH=/usr/local/bin:/usr/bin:/bin \
    XDG_RUNTIME_DIR=$RT LANG=C.UTF-8 "$@"
}

t0=$(date +%s.%N)
as_user env WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 \
  sway > /tmp/sway.log 2>&1 &
for _ in $(seq 1 100); do [ -S "$RT/wayland-1" ] && break; sleep 0.05; done
t1=$(date +%s.%N)

as_user env WAYLAND_DISPLAY=wayland-1 wayvnc 127.0.0.1 5900 > /tmp/wayvnc.log 2>&1 &
for _ in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/5900) 2>/dev/null && break; sleep 0.05; done
t2=$(date +%s.%N)

awk -v a="$t0" -v b="$t1" -v c="$t2" \
  'BEGIN{printf "sway socket %.2f s, VNC listening %.2f s after start\n", b-a, c-a}' | tee /tmp/timing.txt
chmod 644 /tmp/timing.txt

exec websockify --web /usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900
