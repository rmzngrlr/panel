# Faz 5b — Panel'i merkezî MySQL'e bağlama (DEPLOY)

Kod **hazır ve flag-korumalı**. `PANEL_MERKEZI_DB` **kapalıyken (varsayılan) panel hâlâ
SQLite kullanır — sıfır davranış değişikliği.** Aşağıdaki adımlar bayrağı AÇMAK içindir.

> ÖN KOŞUL: **Faz 5a migrasyonu uygulanmış olmalı** (`migrate_to_central.py --apply`),
> yani kullanıcılar MySQL `cctv_db.users`'ta olmalı. Yoksa panel boş kullanıcı deposu görür.

## Ne değişti (kod)
- `config.py`: `PANEL_MERKEZI_DB` bayrağı + `PANEL_MYSQL_*` ayarları.
- `app.py`: MySQL şim katmanı (`_MyConn`/`_MyRes`/`_sql_cevir` — `?`→`%s` + kolon-adı
  `pass_hash→password_hash`, `sec_q→security_question`, `sec_a_hash→security_answer_hash`),
  `_mysql_baglan` (+ idempotent `_merkezi_sema_garanti`), **çift-hash `_sifre_dogrula`**
  (werkzeug **+ bcrypt**; eski CY bcryptjs hash'leri çalışır). `_auth_db`/`_auth_db_init`
  bayrağa göre dallanır. Bayrak kapalıyken bu yolların HİÇBİRİ çalışmaz.
- `Dockerfile`/`requirements.txt`: `PyMySQL` + `bcrypt` eklendi.

## Ağ: panel konteyneri `xserver`'a (MySQL) ulaşmalı
Panel ve xserver ayrı compose ağlarında. **Önerilen: paylaşılan external Docker ağı.**

1. Paylaşılan ağ oluştur (bir kez):
```bash
docker network create rg_sso_net
```
2. `canli-yayin/docker-compose.yml` → `db` (xserver) servisine ağı ekle:
```yaml
  db:
    # ...mevcut...
    networks: [default, rg_sso_net]
# dosya sonu:
networks:
  rg_sso_net:
    external: true
```
3. `panel/docker-compose.yml` → panel servisine ağı ekle (aynı `networks:` external bloğu +
   servise `networks: [default, rg_sso_net]`).

> Alternatif (ağ eklemek istemezsen): panel host'un yayınlanmış portuna bağlanır —
> `PANEL_MYSQL_HOST=172.17.0.1` (docker köprü geçidi) veya compose'a `extra_hosts:
> ["host.docker.internal:host-gateway"]` + `PANEL_MYSQL_HOST=host.docker.internal`.

## .env (panel) — ASLA commit edilmez
```
PANEL_MERKEZI_DB=1
PANEL_MYSQL_HOST=xserver
PANEL_MYSQL_PORT=3306
PANEL_MYSQL_USER=root
PANEL_MYSQL_PASSWORD=<CY .env DB_ROOT_PASSWORD ile aynı>
PANEL_MYSQL_DB=cctv_db
```
> İleride least-privilege hesap (root yerine) önerilir; şimdilik root çalışır.

## Deploy + geri alma
```bash
cd ~/panel && git pull && docker compose up -d --build
```
- Doğrula: panel log'unda `[panel] MERKEZI DB aktif: MySQL xserver:3306/cctv_db`; panele
  giriş + `/ayarlar` çalışır; admin kullanıcı listesi MySQL'den gelir.
- **Geri alma:** `.env`'de `PANEL_MERKEZI_DB=0` yap + rebuild → anında SQLite'a döner
  (SQLite DB'si olduğu gibi duruyordu). Hiçbir yıkıcı adım yok.

## Sonra
- 5c: GörüntüX aynı şekilde merkezî DB'ye (Kestirme `/api/x-video` dahil).
- 5d: Canlı Yayın birleşik perm kolonlarını okur.
- Ardından D + E (ayarlar dişlileri → panel/ayarlar) + "Canlı Yayın" ayar grubu dolar.
