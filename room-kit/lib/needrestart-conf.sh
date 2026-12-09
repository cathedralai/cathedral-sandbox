# Keep needrestart from restarting services on its own (sourced by install.sh and sealed/install-sealed.sh).
#
# On 2 Dec 2026 unattended-upgrades ran needrestart on the Chicago hotel hosts. needrestart restarted
# the services whose libraries had changed, including the hotels' guest units, and 46 customer rooms
# ended (19 Escape rooms and 27 pool rooms). 'l' is list only: needrestart names what is outdated and
# restarts nothing. A restart of a hotel is a roll step (ops/roll/roll.sh), never a side effect of an
# apt upgrade. The file name sorts last in conf.d so it wins over a distro or cloud-init default.
#
# write_needrestart_conf [root]: writes root/etc/needrestart/conf.d/zz-cathedral-no-autorestart.conf.
# root defaults to $ROOM_DESTDIR, empty on a real host. Idempotent: a file that is already right is not
# touched. Written even when needrestart is not installed yet, so a later apt install is covered.
NEEDRESTART_CONF_NAME=zz-cathedral-no-autorestart.conf
NEEDRESTART_CONF_BODY="# Written by the room kit. List what needs a restart; restart nothing (2 Dec 2026: 46 rooms ended).
\$nrconf{restart} = 'l';"

# Also pin unattended-upgrades: Automatic-Reboot must stay false so apt cannot
# reboot a hotel host under live rooms (restart lock plan).
UNATTENDED_UPGRADE_CONF_NAME=zz-cathedral-no-autoreboot.conf
UNATTENDED_UPGRADE_CONF_BODY="// Written by the room kit. Never reboot after unattended-upgrades.
Unattended-Upgrade::Automatic-Reboot \"false\";"

write_needrestart_conf() {
  local root=${1-${ROOM_DESTDIR:-}}
  local dir=$root/etc/needrestart/conf.d
  local file=$dir/$NEEDRESTART_CONF_NAME
  if [ -f "$file" ] && [ "$(cat "$file")" = "$NEEDRESTART_CONF_BODY" ]; then :; else
    mkdir -p "$dir" || return 1
    # Written beside the target and moved in, so needrestart never reads half a file.
    printf '%s\n' "$NEEDRESTART_CONF_BODY" > "$file.part" && chmod 0644 "$file.part" && mv -f "$file.part" "$file" || return 1
    echo "needrestart: wrote $file"
  fi
  local udir=$root/etc/apt/apt.conf.d
  local ufile=$udir/$UNATTENDED_UPGRADE_CONF_NAME
  if [ -f "$ufile" ] && [ "$(cat "$ufile")" = "$UNATTENDED_UPGRADE_CONF_BODY" ]; then return 0; fi
  mkdir -p "$udir" || return 1
  printf '%s\n' "$UNATTENDED_UPGRADE_CONF_BODY" > "$ufile.part" && chmod 0644 "$ufile.part" && mv -f "$ufile.part" "$ufile" || return 1
  echo "unattended-upgrades: wrote $ufile"
}
