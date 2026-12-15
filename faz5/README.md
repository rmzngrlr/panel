# Faz 5 — Merkezî Veritabanı (SSO kimlik/izin/Kestirme birleştirme)

**Amaç:** panel, GörüntüX ve Canlı Yayın'ın ayrı `users` depolarını **tek merkezî
depoda** birleştirmek. Merkez = **mevcut MySQL** (`xserver`, `cctv_db` = Canlı Yayın'ın DB'si).
Böylece panel/admin izin değişiklikleri üç uygulamada da geçerli olur, Kestirme anahtarı
uçtan uca çalışır, ve ayarlar dişlileri tek `/ayarlar`'a yönlenebilir (D + E).

Bu klasör **Faz 5a**'dır: birleşik şema + tek seferlik veri migrasyonu. Uygulamaların
merkezî DB'ye bağlanması ayrı fazlardır (aşağıda).

---

## Neden MySQL `xserver`?
- Gerçek çok-istemcili sunucu (SQLite'ı container'lar arası paylaşmak = kırılgan dosya kilidi).
- Zaten çalışıyor, host'ta 3306 açık, CY zaten kullanıyor.
- CY'nin `propagate()`'i (bir preset → tüm kullanıcıların `streams`'i, tek `FOR UPDATE`
  transaction) presetlerle **aynı DB'de** kalır → atomiklik bozulmaz.

## Birleşik `users` şeması — kolon eşlemesi
CY'nin şekli korunur (`id` AUTO_INCREMENT PK + `username` UNIQUE + `streams`). panel/GX
kullanıcıları **username** ile eşlenir. **Çakışan kavramlar tek kolona iner:**

| panel/GX (SQLite) | Merkez (MySQL) | Not |
|---|---|---|
| `pass_hash` | `password_hash` | **karışık hash:** werkzeug (panel/GX) + bcrypt (CY) |
| `sec_q` | `security_question` | CY'de zaten var |
| `sec_a_hash` | `security_answer_hash` | karışık hash |
| `is_admin`,`p_ext`,`p_dl`,`p_vx` | aynı ad | — |
| `p_cy` | `p_cy` | yalnız panel'de vardı |
| `locked`,`approved`,`ext_version`,`ext_seen`,`xvid_key`,`xvid_enabled`,`created`,`last_seen` | aynı ad | MySQL'e **eklenir** |
| (yok) | `streams` | CY app verisi; panel/GX kullanıcıları için `'[]'` |

Zaman damgaları REAL epoch → `DOUBLE` (TZ dönüşümü yok). Booleanlar `TINYINT(1)`.
`xvid_devices` tablosu MySQL'de yeniden oluşturulur (CY'de yoktu).

Referans DDL: [`schema.sql`](schema.sql). Fiili (idempotent) uygulama scriptin
`ensure_schema()` adımıdır.

## Birleştirme kuralları (scriptte kodlu)
- **panel = birincil kimlik otoritesi** (SSO imzalayan + p_cy sahibi), GX ikincil.
  panel∩GX örtüşmesinde **panel kazanır**; farklar raporlanır.
- Kimlik kümesi ↔ CY MySQL (username ile):
  - **yalnız-CY**: satır dokunulmaz (ALTER varsayılanı `approved=1`, izinler `0`).
  - **yalnız-kimlik**: MySQL'e yeni satır **INSERT** (`streams='[]'`).
  - **örtüşen**: MySQL satırının kimlik+izin kolonları **UPDATE**; **CY `streams` ve `id` KORUNUR**.
- **Şifre/cevap hash'leri olduğu gibi taşınır** (werkzeug + bcrypt KARIŞIK). Script hash
  **üretmez/çevirmez**. → Faz 5b'de panel doğrulayıcı **her iki şemayı** da desteklemeli
  (hash önekine göre: `pbkdf2:`/`scrypt:` → werkzeug, `$2b$` → bcrypt). Aksi halde
  önceden-bcrypt kullanıcılar panel'den giriş yapamaz.
- Örtüşen kullanıcıda şifre farklıysa (ör. CY'de ayrı şifre) **UPDATE kimlik şifresini
  yazar** → kullanıcının eski CY şifresi çalışmaz (SSO ile tek şifre; rapor bunu listeler).

## Sunucuda çalıştırma
SQLite dosyaları Docker volume'lerinde. Önce dışarı al (ya da mount et):
```bash
docker cp panel_sunucu:/data/panel.db ./panel.db
docker cp goruntux_sunucu:/data/goruntux.db ./goruntux.db
```
**1) MUTLAKA önce yedek** (geri dönüş için):
```bash
docker exec xserver sh -c 'mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" cctv_db' > cctv_db_yedek.sql
```
**2) Tam dry-run** (MySQL salt-okunur; hiçbir şey yazılmaz):
```bash
python3 -I migrate_to_central.py --panel-db panel.db --gx-db goruntux.db \
    --mysql-host 127.0.0.1 --mysql-user root --mysql-db cctv_db --out plan.json
```
(`MYSQL_PASSWORD` ortam değişkeni veya `--mysql-password` ile şifre.) `pymysql` gerekir:
`pip install pymysql`. Host'tan 3306 açık; container içinden `--mysql-host xserver`.

**3) `plan.json` + çıktıdaki CAKISMALAR'ı incele** — özellikle:
- şifre-hash çakışmaları (örtüşen kullanıcılarda hangi şifre geçerli olacak),
- `is_admin` farkları,
- yanlış/beklenmedik INSERT (üretimde olmaması gereken kullanıcı).

**4) Onaylıyorsan uygula** (ensure_schema + INSERT/UPDATE, tek transaction):
```bash
python3 -I migrate_to_central.py --panel-db panel.db --gx-db goruntux.db \
    --mysql-host 127.0.0.1 --mysql-user root --mysql-db cctv_db --apply
```

## Geri alma (rollback)
- Script **yalnız kolon EKLER** + `users`'a INSERT/UPDATE yapar; **SQLite DB'lere dokunmaz**.
- Uygulamalar hâlâ kendi SQLite'larını okuyor (5b/5c flag'leri açılana dek) → migrasyon
  canlıyı etkilemez, güvenle tekrar çalıştırılabilir (INSERT'ler username UNIQUE'e takılırsa
  önce temizle; UPDATE'ler idempotent).
- Tam geri dönüş: `cctv_db_yedek.sql`'den geri yükle.

## Sonraki fazlar (henüz YOK)
- **5b** — panel merkezî DB'ye bağlanır (`PANEL_MERKEZI_DB` flag; sqlite3 → PyMySQL;
  login doğrulayıcı werkzeug **+ bcrypt**). SQLite fallback kalır.
- **5c** — GörüntüX merkezî DB'ye bağlanır (`GX_MERKEZI_DB`), `/api/x-video` Kestirme dahil;
  yerel shadow-provision kalkar. → Kestirme uçtan uca çalışır.
- **5d** — CY birleşik perm kolonlarını okur (is_admin merkezden; opsiyonel approved/locked);
  CY `db.ts` boot'ta aynı ALTER'ları yeniden-garanti eder. → panel/admin CY'yi gerçekten yönetir.
- Ardından **D + E** (ayarlar dişlileri → panel/ayarlar) sorunsuz tamamlanır.

> Deploy = kullanıcının docker rebuild'leri. Her faz flag-korumalı + tek tek deploy edilebilir.
