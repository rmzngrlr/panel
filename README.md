# RG Medya Panel — Tek Giriş (SSO) Portalı

`panel.rgmedya.tr` — tüm uygulamaların **tek giriş** noktası ve **merkezî yönetim** merkezi.
Kullanıcı burada bir kez giriş yapar; GörüntüX ve Canlı Yayın'a **ikinci giriş olmadan** (SSO) geçer.
`rgmedya.tr` → `panel.rgmedya.tr`'ye yönlenir.

## Mimari

```
rgmedya.tr ──(redirect)──▶ panel.rgmedya.tr
                               │  /login  (TEK giriş — merkezî kullanıcı DB)
                               ▼  başarı → .rgmedya.tr alanına imzalı JWT çerezi (sso_session)
                          Portal: [GörüntüX] [Canlı Yayın]  (+[Hesabını Bil] yalnız admin)
                               │ tıkla
          ┌────────────────────┼─────────────────────┐
          ▼                    ▼                      ▼
 goruntux.rgmedya.tr   canliyayin.rgmedya.tr    hesabinibil.rgmedya.tr
 (sso_session doğrula,      (sso_session doğrula,          (kendi girişi — SSO dışı)
  login YOK)           login YOK)
```

- **Kimlik otoritesi:** panel. Kullanıcı deposu MERKEZÎ (`panel.db`, SQLite), **GörüntüX auth'u baz alır**
  (werkzeug hash, güvenlik sorusu kurtarma, tek-cihaz oturumu, cihaz limiti, kilit/onay, idempotent admin tohumu).
- **SSO mekanizması:** giriş sonrası `.rgmedya.tr` alanına kapsamlı **httponly JWT çerezi** (`sso_session`, HS256,
  paylaşılan `SSO_SECRET`). Üç servis de aynı anahtarı kullanır. JWT kimliği taşır; izin/kilit CANLI kontrol
  (panel `/api/me`) ile doğrulanır → kilit/onay/izin değişimi anında etkili.
- **Birleşik admin:** `panel.rgmedya.tr/admin` — kullanıcı listesi + izin toggle'ları
  (Eklenti / Video İndirme / VideoX / Kestirme / **Canlı Yayın**) + kilit/onay/sil + Canlı Yayın "Hazır Kanallar".
  `goruntux.rgmedya.tr/admin` KALKAR.
- **İzinler (merkezî kolonlar):** `is_admin`, `p_ext`, `p_dl`, `p_vx`, `xvid_enabled` (GörüntüX) + **`p_cy`** (Canlı Yayın kullanma).
  Her uygulama yalnız kendi iznini uygular; panel hepsini yönetir.

## Dosya düzeni
```
panel/
  app.py              # Flask: auth çekirdeği (GörüntüX'ten) + JWT + /login /logout /api/me + portal + /admin
  config.py           # sabitler + .env yükleyici (SSO_SECRET, SSO_DOMAIN, uygulama listesi, DB yolu)
  assets/pages/       # login.html, locked.html, beklemede.html (+ portal/admin)
  Dockerfile          # python:3.11-slim, gunicorn :3021
  docker-compose.yml  # panel + cloudflared (panel.rgmedya.tr → panel:3021), panel_data volume
  .env.example        # ADMIN_SIFRE, SSO_SECRET, SSO_DOMAIN, URL_*, CF_TUNNEL_TOKEN
```

## Yerel çalıştırma
```
cd /Users/rgurler/panel
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
cp .env.example .env    # ADMIN_SIFRE + SSO_SECRET doldur; SSO_DOMAIN BOŞ bırak (localhost)
./venv/bin/python app.py
```

## Üretime alma (Ubuntu sunucu — ayrı Docker konteyner)
1. DNS + Cloudflare Tunnel: `panel.rgmedya.tr` → `panel:3021`.
2. `rgmedya.tr` → `panel.rgmedya.tr` yönlendirme (Cloudflare kuralı).
3. `.env`: `SSO_SECRET` (goruntux + canli-yayin ile AYNI), `SSO_DOMAIN=.rgmedya.tr`, `CF_TUNNEL_TOKEN`.
4. `docker compose up -d --build`.

## Fazlar
- [x] **Faz 1 — altyapı (sunucu):** subdomain + tünel + redirect + paylaşılan secret _(kullanıcı tarafı)_
- [ ] **Faz 2 — panel servisi:** auth çekirdeği + JWT + login + /api/me + portal + birleşik admin _(bu repo)_
- [ ] **Faz 3 — GörüntüX:** `sso_session` doğrula, kendi /login + /admin'i panele yönlendir
- [ ] **Faz 4 — Canlı Yayın:** backend `sso_session` doğrula, frontend login + admin sekmeleri kalk
- [ ] **Faz 5 — kullanıcı birleştirme + uçtan uca test** (GörüntüX DB tohum; yalnız Canlı Yayın'da olanlar tek-sefer sıfırlar)

## Açık karar
- Hesap ayarları (şifre/güvenlik sorusu değiştir) de panelde mi toplansın (merkezî auth → mantıklı) yoksa her app'te mi kalsın — Faz 3/4'te netleşir.
