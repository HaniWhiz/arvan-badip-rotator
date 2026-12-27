#!/bin/sh
# Run as root on a server with several public IPs (one network card per IP).
# 1) prints the network state (nothing is changed yet)
# 2) installs the service "arvin-srcroute": every public IP answers through its own card.
# Remove: systemctl disable --now arvin-srcroute; rm /usr/local/sbin/arvin-srcroute
#         /etc/systemd/system/arvin-srcroute.service; then reboot
[ "$(id -u)" = 0 ] || { echo "run this as root"; exit 1; }

show() {
  echo "--- addresses"; ip -br -4 addr show scope global
  echo "--- default routes"; ip -4 route show default
  echo "--- rules"; ip -4 rule show
}
echo "===== BEFORE ====="; show

cat > /usr/local/sbin/arvin-srcroute <<'AGENT'
#!/bin/sh
# Source routing: table 1000+ifindex per card, rule "from <its IP> lookup <table>".
once() {
  have=""
  for pair in $(ip -4 -o addr show scope global | awk '{print $2"|"$4}'); do
    dev=${pair%%|*}; ip=${pair#*|}; ip=${ip%%/*}
    idx=$(cat "/sys/class/net/$dev/ifindex" 2>/dev/null) || continue
    # the card's gateway: its default route, or its DHCP lease if another card replaced that route
    gw=$(ip -4 route show default dev "$dev" | awk '$2=="via" {print $3; exit}')
    [ -n "$gw" ] || gw=$(sed -n 's/^ROUTER=\([0-9.]*\).*/\1/p' "/run/systemd/netif/leases/$idx" 2>/dev/null)
    [ -n "$gw" ] || continue
    tbl=$((1000 + idx))
    net=$(ip -4 route show dev "$dev" proto kernel scope link | awk '{print $1; exit}')
    [ -n "$net" ] && ip route replace "$net" dev "$dev" src "$ip" table "$tbl"
    ip route replace default via "$gw" dev "$dev" src "$ip" table "$tbl" onlink
    ip -4 rule show | grep -q "from $ip lookup $tbl *$" || ip rule add from "$ip" lookup "$tbl" priority "$tbl"
    have="$have $ip "
  done
  ip -4 rule show | awk -F'[: \t]+' '$1>=1000 && $1<2000 && $2=="from" {print $1, $3}' | while read -r prio src; do
    case "$have" in *" $src "*) ;; *) ip rule del priority "$prio"; ip route flush table "$prio" 2>/dev/null ;; esac
  done
}
[ "$1" = once ] && { once; exit 0; }
while :; do once; sleep 3; done
AGENT
chmod 755 /usr/local/sbin/arvin-srcroute

cat > /etc/systemd/system/arvin-srcroute.service <<'UNIT'
[Unit]
Description=Each public IP answers through its own network card
After=network-online.target

[Service]
ExecStart=/usr/local/sbin/arvin-srcroute
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable arvin-srcroute >/dev/null 2>&1
systemctl restart arvin-srcroute; sleep 2
echo "===== AFTER ====="; show
echo "service: $(systemctl is-active arvin-srcroute)"
