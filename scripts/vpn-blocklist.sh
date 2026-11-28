#!/bin/bash
# vpn-blocklist.sh — пересборка блокировки: цепочка на хосте + блок-лист и
# карантин внутри netns контейнера Amnezia.
# Запускается systemd-таймером (vpn-blocklist.timer) каждые 5 минут.
set -euo pipefail

# === Раскладка сервера: /etc/omerta-enforcer.env ===
ENV_FILE="/etc/omerta-enforcer.env"
if [ ! -f "$ENV_FILE" ]; then
  echo "ОШИБКА: нет $ENV_FILE — заполни раскладку (см. README, «Шаг 4»)"; exit 1
fi
. "$ENV_FILE"
: "${CTR:?нет CTR в $ENV_FILE}"
: "${VPN_SUBNET:?нет VPN_SUBNET в $ENV_FILE}"
: "${AWG_IF:?нет AWG_IF в $ENV_FILE}"
: "${BRIDGE_IF:?нет BRIDGE_IF в $ENV_FILE}"
: "${BRIDGE_IP:?нет BRIDGE_IP в $ENV_FILE}"
# =====================================================

# --- self-healing: правила перехвата DNS (восстанавливаются на каждом тике,
# если что-то смыло их при загрузке) ---
for proto in udp tcp; do
  iptables -t nat -C PREROUTING -i "$BRIDGE_IF" -s "$VPN_SUBNET" -p $proto --dport 53 -j DNAT --to-destination "$BRIDGE_IP:53" 2>/dev/null || \
  iptables -t nat -A PREROUTING -i "$BRIDGE_IF" -s "$VPN_SUBNET" -p $proto --dport 53 -j DNAT --to-destination "$BRIDGE_IP:53"
done

LIST="/etc/vpn-blocklist.domains"
IPS="/etc/vpn-blocklist.ips"
QCONF="/etc/vpn-quarantine.conf"
CHAIN="VPN-BLK"

# --- параметры карантина (дефолты, если конфига нет) ---
HITCOUNT=5; WINDOW=60; BANTIME=180
if [ -f "$QCONF" ]; then . "$QCONF"; fi

# --- собираем пул IP (домены резолвим через внешний DNS + статика) ---
POOL=$(mktemp)
trap 'rm -f "$POOL"' EXIT
while read -r domain; do
  domain="${domain%%#*}"                      # отрезаем хвостовой комментарий
  domain="$(printf '%s' "$domain" | tr -d '[:space:]')"
  [ -z "$domain" ] && continue
  dig +short A "$domain" @1.1.1.1 | grep -E '^[0-9.]+$' >> "$POOL" || true
done < "$LIST"
if [ -f "$IPS" ]; then
  grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$' "$IPS" >> "$POOL" || true
fi

# --- ХОСТ: цепочка VPN-BLK в DOCKER-USER ---
iptables -N "$CHAIN" 2>/dev/null || true
iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null || iptables -I DOCKER-USER 1 -j "$CHAIN"
iptables -F "$CHAIN"
sort -u "$POOL" | while read -r ip; do
  iptables -A "$CHAIN" -s "$VPN_SUBNET" -d "$ip" -j DROP
done

# --- КОНТЕЙНЕР: блок-лист + карантин ---
if [ "$(docker inspect -f '{{.State.Running}}' "$CTR" 2>/dev/null || echo false)" = "true" ]; then
  {
    echo 'iptables -N VPN-BLK-C 2>/dev/null || true'
    echo 'iptables -N BLKHIT 2>/dev/null || true'
    echo 'iptables -N VPNQ 2>/dev/null || true'
    echo 'iptables -N VPN-QCHECK 2>/dev/null || true'
    echo 'iptables -F VPN-BLK-C; iptables -F BLKHIT; iptables -F VPNQ; iptables -F VPN-QCHECK'
    # фиксируем попадание, дропаем пакет
    echo 'iptables -A BLKHIT -m recent --set --name blkh'
    echo "iptables -A BLKHIT -m recent --rcheck --seconds $WINDOW --hitcount $HITCOUNT --name blkh -j VPNQ"
    echo 'iptables -A BLKHIT -j DROP'
    # превышен порог → источник в карантин
    echo 'iptables -A VPNQ -m recent --set --name vpnq -j DROP'
    # проверка карантина: помечен за последние BANTIME сек → DROP всего трафика
    echo "iptables -A VPN-QCHECK -m recent --rcheck --seconds $BANTIME --name vpnq -j DROP"
    # стабильные прыжки (не зависят от параметров — не плодят дублей при смене конфига)
    echo "iptables -C FORWARD -i $AWG_IF -j VPN-QCHECK 2>/dev/null || iptables -I FORWARD 1 -i $AWG_IF -j VPN-QCHECK"
    echo "iptables -C FORWARD -i $AWG_IF -j VPN-BLK-C 2>/dev/null || iptables -I FORWARD 2 -i $AWG_IF -j VPN-BLK-C"
    # IP блок-листа
    sort -u "$POOL" | while read -r ip; do
      echo "iptables -A VPN-BLK-C -d $ip -j BLKHIT"
    done
  } | docker exec -i "$CTR" sh -s
fi

# --- ХОСТ: локальные прокси (Xray, sing-box и подобные) ---
# Прокси рождает пакеты на хосте: они идут через OUTPUT, а не через FORWARD,
# поэтому цепочка VPN-BLK их не видит. Если в PROXY_UIDS перечислены uid'ы таких
# процессов, режем их по тому же пулу через ipset — O(1) на пакет вместо сотен правил.
PCHAIN="VPN-PROXY"
PSET="omerta_proxy"
apply_proxy_block() {
  ipset create "$PSET" hash:net -exist
  ipset flush "$PSET"
  sort -u "$POOL" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]{1,2})?$' | sed 's|/32$||' | while read -r ip; do
    echo "add $PSET $ip"
  done | ipset restore -exist
  iptables -N "$PCHAIN" 2>/dev/null || true
  iptables -C OUTPUT -j "$PCHAIN" 2>/dev/null || iptables -I OUTPUT 1 -j "$PCHAIN"
  iptables -F "$PCHAIN"
  for uid in $PROXY_UIDS; do
    iptables -A "$PCHAIN" -m owner --uid-owner "$uid" -m set --match-set "$PSET" dst -j DROP
  done
}

if [ -n "${PROXY_UIDS:-}" ]; then
  if command -v ipset >/dev/null; then
    # сбой здесь не должен валить блок-лист VPN-клиентов — он уже собран выше
    apply_proxy_block || echo "ПРЕДУПРЕЖДЕНИЕ: блокировка локальных прокси не применилась"
    echo "Локальные прокси (PROXY_UIDS=$PROXY_UIDS): правил $(iptables -S "$PCHAIN" 2>/dev/null | grep -c DROP || true)"
  else
    echo "ПРЕДУПРЕЖДЕНИЕ: PROXY_UIDS задан, но ipset не установлен — прокси не блокируются (apt install ipset)"
  fi
elif iptables -S "$PCHAIN" >/dev/null 2>&1; then
  # выключили: снять правила, оставшиеся с прошлого запуска
  iptables -F "$PCHAIN"
fi
