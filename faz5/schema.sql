-- =====================================================================
-- Faz 5 — MERKEZI VERITABANI: birlesik `users` semasi (REFERANS)
-- =====================================================================
-- Hedef motor: MEVCUT MySQL (`xserver`, veritabani `cctv_db`) = Canli Yayin'in DB'si.
-- Bu dosya hedef SEKLI belgeler; FIILI uygulama migrate_to_central.py'nin
-- ensure_schema() adimidir (ER_DUP_FIELDNAME yutan idempotent ALTER'lar) — boylece
-- CANLI CY verisi (presetler, youtube_cache, mevcut kullanicilar) uzerinde guvenle
-- tekrar tekrar calistirilabilir. Asagidaki ALTER'lar elle de calistirilabilir ama
-- MySQL 8 "ADD COLUMN IF NOT EXISTS" DESTEKLEMEZ → kolon varsa hata verir (zararsiz).
--
-- CAKISAN KAVRAMLAR TEK KOLONA iner (iki ayri kolon ACILMAZ):
--   panel/GX  pass_hash        -> CY  password_hash          (karisik hash: werkzeug + bcrypt)
--   panel/GX  sec_q            -> CY  security_question
--   panel/GX  sec_a_hash       -> CY  security_answer_hash   (karisik hash: werkzeug + bcrypt)
--   is_admin  her iki tarafta ayni adla
-- CY'nin SEKLI korunur: id (AUTO_INCREMENT PK) + username (UNIQUE) + streams (CY app verisi).
-- panel/GX kullanicilari username ile eslenir; id'yi SADECE CY kodu kullanir (streams propagate).
--
-- Zaman damgalari: panel/GX REAL unix-epoch float -> MySQL DOUBLE (epoch korunur, TZ donusumu YOK).
-- Booleanlar: TINYINT(1).
-- =====================================================================

-- --- Birlesik `users` tablosunun HEDEF sekli (CY'de zaten var olan 7 kolon + eklenecek 12) ---
-- Zaten var (CY):  id, username, password_hash, security_question, security_answer_hash, streams, is_admin
-- Eklenecek 12 kolon (idempotent):
ALTER TABLE users ADD COLUMN p_ext        TINYINT(1)  NOT NULL DEFAULT 0;  -- GX izin: eklenti
ALTER TABLE users ADD COLUMN p_dl         TINYINT(1)  NOT NULL DEFAULT 0;  -- GX izin: indirme
ALTER TABLE users ADD COLUMN p_vx         TINYINT(1)  NOT NULL DEFAULT 0;  -- GX izin: VideoX
ALTER TABLE users ADD COLUMN p_cy         TINYINT(1)  NOT NULL DEFAULT 0;  -- Canli Yayin kullanma izni
ALTER TABLE users ADD COLUMN locked       TINYINT(1)  NOT NULL DEFAULT 0;  -- kill-switch
ALTER TABLE users ADD COLUMN approved     TINYINT(1)  NOT NULL DEFAULT 1;  -- onay bekleme (CY kullanicilari 1)
ALTER TABLE users ADD COLUMN ext_version  VARCHAR(255) NULL;               -- eklenti surumu (telemetri)
ALTER TABLE users ADD COLUMN ext_seen     DOUBLE       NULL;               -- eklenti son gorulme (epoch)
ALTER TABLE users ADD COLUMN xvid_key     VARCHAR(255) NULL;               -- Kestirme kisisel anahtar
ALTER TABLE users ADD COLUMN xvid_enabled TINYINT(1)  NOT NULL DEFAULT 0;  -- admin Kestirme ac/kapat
ALTER TABLE users ADD COLUMN created      DOUBLE       NULL;               -- olusturma (epoch)
ALTER TABLE users ADD COLUMN last_seen    DOUBLE       NULL;               -- son gorulme (epoch)

-- Hizli anahtar aramasi (Kestirme /api/x-video xvid_key ile sorgular):
CREATE INDEX idx_users_xvid_key ON users (xvid_key);

-- --- Kestirme cihaz sayaci (panel/GX'te var, CY'de YOK → yeni) ---
CREATE TABLE IF NOT EXISTS xvid_devices (
    username   VARCHAR(255) NOT NULL,
    dev        VARCHAR(255) NOT NULL,
    first_seen DOUBLE,
    last_seen  DOUBLE,
    cnt        INT NOT NULL DEFAULT 0,
    PRIMARY KEY (username, dev)
);

-- NOT: preset_channels, youtube_cache ve streams (CY'ye ozgu uygulama verisi) DEGISMEZ —
-- CY'nin propagate() islemi presetlerle AYNI DB'de kaldigi icin tek-transaction atomikligi korunur.
-- NOT: sessions tablosu uygulama-yerel kalir (panel/GX kendi oturum tablolarini tutar); SSO cerezi
-- zaten kimligi tasidigi icin oturum tablosunu MERKEZILESTIRMEK sart degildir (Faz 5b/5c karari).
