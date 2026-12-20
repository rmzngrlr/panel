#!/usr/bin/env bash
# deploy.sh - Panel guncelle (cold-start fix).  KULLANIM:  git pull && ./deploy.sh
#
# Neden/fix: goruntux ile AYNI kok neden. Cloudflare Tunnel'den beri `docker compose up -d --build`
# panel_sunucu container'ini YENIDEN YARATINCA panel_tunnel (cloudflared) origin'i kaybediyor
# (Docker embedded DNS "lookup panel ... server misbehaving" + ardindan "connect: connection
# refused"). Worker hazir olsa bile cloudflared bozuk DNS/baglantiyi cache'leyip ~25s 502 donuyor.
#
# Fix: panel GERCEKTEN yeniden yaratildiysa (eski/yeni container id farkli) worker hazir olunca
# cloudflared'i yeniden baslat -> taze DNS + temiz baglanti -> hazir origin'e aninda baglanir.
# Degismedi ise cloudflared'e DOKUNMAZ. Compose/app degismez; gate YOK; geri-alinabilir.
# Ilgili: [[gx-coldstart-cloudflared-dns]]
set -u
cd "$(dirname "$0")"

OLD=$(docker inspect -f '{{.Id}}' panel_sunucu 2>/dev/null || echo yok)
echo "[deploy] Panel build + up..."
docker compose up -d --build panel
NEW=$(docker inspect -f '{{.Id}}' panel_sunucu 2>/dev/null || echo yok)

if [ "$OLD" = "$NEW" ]; then
  echo "[deploy] Panel container degismedi -> cloudflared yenilemeye gerek yok. Bitti."
  exit 0
fi

echo "[deploy] worker hazir bekleniyor (tunelsiz)..."
ok=0
for i in $(seq 1 120); do
  if docker exec panel_sunucu python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:3021/login',timeout=2)" >/dev/null 2>&1; then
    echo "[deploy] worker hazir (${i}. kontrol)."; ok=1; break
  fi
  sleep 0.5
done
[ "$ok" = 1 ] || echo "[deploy][uyari] worker ~60s'de hazir olmadi; yine de cloudflared yenileniyor."

echo "[deploy] cloudflared taze baglaniyor..."
docker compose restart cloudflared
echo "[deploy] bitti. Panel birkac saniye icinde acilir."
