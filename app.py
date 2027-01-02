# -*- coding: utf-8 -*-
# =====================================================================================
# RG Medya Panel — Tek Giris (SSO) Portali
# -------------------------------------------------------------------------------------
# Kimlik otoritesi. Auth cekirdegi GoruntuX'ten BIREBIR aktarildi (werkzeug hash, guvenlik
# sorusu, tek-cihaz oturumu, cihaz limiti, kilit/onay, idempotent admin tohumu) + MERKEZI
# kullanici deposu (panel.db) + YENI 'p_cy' izni (Canli Yayin kullanma) + paylasilan JWT cerezi.
#
# SSO: giris sonrasi ".rgmedya.tr" alanina imzali httponly JWT cerezi (sso_session) yazilir. JWT
# { sub=kullanici, jti=oturum-token } tasir; GoruntuX + Canli Yayin bu cerezi YEREL dogrular
# (paylasilan SSO_SECRET), canli kilit/izin icin panel /api/auth/me yoklar. Oturum/tek-cihaz/
# iptal durumu SQLite sessions tablosunda (jti) -> JWT yalnizca imzali tasima zarfi.
# =====================================================================================
import os
import re
import time
import json
import secrets
import hashlib
import threading
import sqlite3

import jwt as _pyjwt
from flask import Flask, request, jsonify, Response, send_from_directory, redirect
from werkzeug.security import generate_password_hash, check_password_hash

import config

app = Flask(__name__)

# ---- SSO imza anahtari: uretimde ZORUNLU. Bos ise dev-fallback uret + uyar (her restart'ta
#      oturumlar duser; uretimde ASLA bos birakma -> .env SSO_SECRET). ----
SSO_SECRET = config.SSO_SECRET
if not SSO_SECRET:
    SSO_SECRET = secrets.token_urlsafe(48)
    print("[panel] UYARI: SSO_SECRET tanimli DEGIL -> gecici dev anahtari uretildi. "
          "Uretimde .env'e SABIT SSO_SECRET yaz (yoksa her restart oturumlari duser + apps dogrulayamaz).", flush=True)

GX_ADMIN_KULLANICI = config.ADMIN_KULLANICI
SSO_COOKIE = config.SSO_COOKIE
SSO_DOMAIN = config.SSO_DOMAIN
SSO_MAXAGE = config.SSO_MAXAGE
JWT_ALG = config.JWT_ALG
GX_AUTH_ZORUNLU = config.AUTH_ZORUNLU

# ---- Asset yukleyici ----
_ASSET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")


def _asset_oku(rel):
    with open(os.path.join(_ASSET_DIR, rel), "r", encoding="utf-8") as f:
        return f.read()


# =====================================================================================
#                                  AUTH CEKIRDEGI
#          (GoruntuX app.py'den aktarildi; farklar: p_cy kolonu + JWT cerez + config)
# =====================================================================================
_AUTH_LOCK = threading.RLock()
_AUTH_DB = None


# =====================================================================================
# [FAZ 5b] MERKEZI DB (MySQL) KATMANI — bayrak config.MERKEZI_DB (env PANEL_MERKEZI_DB).
#   KAPALI (varsayilan): asagidaki SQLite yolu BIREBIR kullanilir (SIFIR regresyon).
#   ACIK: ayni auth cekirdegi MySQL (xserver/cctv_db) uzerinde calisir. Panel kodu
#   pass_hash/sec_q/sec_a_hash adlarini kullanir; merkezi (CY baz) tablo
#   password_hash/security_question/security_answer_hash tutar -> sim bu adlari + '?'
#   yer-tutucusunu cevirir ve satirlara panel-adi takma anahtar ekler. Tum DB erisimi
#   _AUTH_LOCK ile serilestirilir (gunicorn -w1) -> tek paylasimli baglanti (SQLite ile ayni model).
# =====================================================================================
_COL_MAP = {"pass_hash": "password_hash", "sec_q": "security_question", "sec_a_hash": "security_answer_hash"}
_COL_RE = re.compile(r"\b(" + "|".join(map(re.escape, _COL_MAP)) + r")\b")


def _sql_cevir(sql):
    # panel kolon adlari -> merkezi adlar, sonra '?' -> '%s' (auth SQL'inde LIKE/% YOK -> guvenli).
    return _COL_RE.sub(lambda m: _COL_MAP[m.group(1)], sql).replace("?", "%s")


class _MyRes:
    """fetchone/fetchall sonuclarina panel-adi takma anahtar ekler, cursor'i kapatir."""
    __slots__ = ("_cur",)

    def __init__(self, cur):
        self._cur = cur

    @staticmethod
    def _fix(row):
        if row is None:
            return None
        for p, c in _COL_MAP.items():
            if c in row:
                row[p] = row[c]   # r["pass_hash"] vb. panel adiyla da okunabilsin
        return row

    def fetchone(self):
        if self._cur is None:
            return None
        r = self._fix(self._cur.fetchone())
        self._cur.close()
        return r

    def fetchall(self):
        if self._cur is None:
            return []
        rows = [self._fix(x) for x in self._cur.fetchall()]
        self._cur.close()
        return rows


class _MyConn:
    """SQLite baglanti arayuzunu (execute/commit) MySQL uzerinde taklit eder (DictCursor)."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, params=()):
        try:
            self._conn.ping(reconnect=True)
        except Exception:
            pass
        cur = self._conn.cursor()
        cur.execute(_sql_cevir(sql), params)
        if cur.description is None:   # INSERT/UPDATE/DELETE -> sonuc kumesi yok
            cur.close()
            return _MyRes(None)
        return _MyRes(cur)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        # [ATOMIK SILME] _auth_delete_user hata-rollback'i icin (SQLite ile ayni arayuz).
        try:
            self._conn.rollback()
        except Exception:
            pass


def _merkezi_sema_garanti(raw):
    # users CY tarafindan olusturulmus; eksik panel/GX kolonlarini idempotent ekle (5a schema.sql ile ayni).
    import pymysql
    eklemeler = [
        "ADD COLUMN p_ext TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN p_dl TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN p_vx TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN p_cy TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN p_cy_rec TINYINT(1) NOT NULL DEFAULT 0",   # [CY KAYIT] Canli Yayin KAYIT izni (izlemeden BAGIMSIZ; default kapali, admin muaf)
        "ADD COLUMN p_gx TINYINT(1) NOT NULL DEFAULT 1",
        "ADD COLUMN p_gx_linkrapor TINYINT(1) NOT NULL DEFAULT 0",   # [GX LINK RAPORU] profil taramasi sonuc ekraninda 'sadece linkler' raporu izni (default kapali, admin muaf)
        "ADD COLUMN locked TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN approved TINYINT(1) NOT NULL DEFAULT 1",
        "ADD COLUMN ext_version VARCHAR(255) NULL",
        "ADD COLUMN ext_seen DOUBLE NULL",
        "ADD COLUMN xvid_key VARCHAR(255) NULL",
        "ADD COLUMN xvid_enabled TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN created DOUBLE NULL",
        "ADD COLUMN last_seen DOUBLE NULL",
        "ADD COLUMN sira INTEGER NULL",
        "ADD COLUMN xvid_dev_limit INT NOT NULL DEFAULT 1",
        "ADD COLUMN kvkk_onay BIGINT NOT NULL DEFAULT 0",
        "ADD COLUMN kvkk_kapsam TEXT NULL",   # [KVKK] "<surum>|<apps>" onay kapsami (uygulama + metin surumu)
        "ADD COLUMN req_gx BIGINT NOT NULL DEFAULT 0",    # [ERISIM TALEBI] GörüntüX acilma talebi (epoch; 0=yok)
        "ADD COLUMN req_cy BIGINT NOT NULL DEFAULT 0",    # [ERISIM TALEBI] Canli Yayin acilma talebi
        "ADD COLUMN req_acct BIGINT NOT NULL DEFAULT 0",  # [ERISIM TALEBI] Hesap (kilit/onay) acilma talebi
        "ADD COLUMN req_ext BIGINT NOT NULL DEFAULT 0",       # [ERISIM TALEBI] Eklenti izni talebi
        "ADD COLUMN req_download BIGINT NOT NULL DEFAULT 0",  # [ERISIM TALEBI] Video Indirme izni talebi
        "ADD COLUMN req_videox BIGINT NOT NULL DEFAULT 0",    # [ERISIM TALEBI] VideoX izni talebi
        "ADD COLUMN req_cy_rec BIGINT NOT NULL DEFAULT 0",    # [ERISIM TALEBI] Canli Yayin Kayit izni talebi
        "ADD COLUMN req_xvid BIGINT NOT NULL DEFAULT 0",      # [ERISIM TALEBI] Kestirme izni talebi
    ]
    with raw.cursor() as cur:
        for a in eklemeler:
            try:
                cur.execute("ALTER TABLE users " + a)
            except Exception as e:
                # [DAYANIKLILIK] Tek bir ADD COLUMN hatasi (zaten var=1060 / ALTER yetkisi yok / baska)
                # TUM app'i dusurmesin -> logla, devam et. Eksik kolonu kod _row_val/try-except ile tolere eder.
                try:
                    print("[panel merkezi-sema] ADD COLUMN atlandi: " + str(a) + " -> " + str(e), flush=True)
                except Exception:
                    pass
        # panel INSERT'leri sec_q/sec_a_hash vermez -> NOT NULL DEFAULT '' (idempotent MODIFY).
        for mod in ("security_question", "security_answer_hash"):
            try:
                cur.execute("ALTER TABLE users MODIFY " + mod + " VARCHAR(255) NOT NULL DEFAULT ''")
            except pymysql.err.OperationalError:
                pass
        try:
            cur.execute("CREATE INDEX idx_users_xvid_key ON users (xvid_key)")
        except pymysql.err.OperationalError as e:
            if not (e.args and e.args[0] == 1061):  # ER_DUP_KEYNAME
                raise
        cur.execute("""CREATE TABLE IF NOT EXISTS xvid_devices (
            username VARCHAR(255) NOT NULL, dev VARCHAR(255) NOT NULL,
            first_seen DOUBLE, last_seen DOUBLE, cnt INT NOT NULL DEFAULT 0,
            PRIMARY KEY (username, dev))""")
        cur.execute("""CREATE TABLE IF NOT EXISTS sessions (
            token VARCHAR(255) PRIMARY KEY, username VARCHAR(255),
            created DOUBLE, last_seen DOUBLE, ua TEXT)""")
        # [SILME KAYIT DEFTERI] Silinen hesaplarin KALICI izi (hesap verilebilirlik). KVKK-uyumlu: KISISEL VERI
        # TUTMAZ -> yalniz kullanici adi + silinme epoch'u + kim sildi (deleted_by==username -> kendi; aksi -> admin adi).
        cur.execute("""CREATE TABLE IF NOT EXISTS deleted_users (
            id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(255) NOT NULL,
            deleted_at BIGINT NOT NULL, deleted_by VARCHAR(255) NULL)""")
        # [GENEL AYAR] Tek-satir key/value genel ayar deposu ( or. xvid_shortcut_url). CREATE-only -> mevcut
        # tabloya ALTER YOK (prod-kesinti riski yok); yeni global ayarlar buraya eklenir.
        cur.execute("""CREATE TABLE IF NOT EXISTS app_config (
            k VARCHAR(191) PRIMARY KEY, v TEXT)""")
        # [SURUM KANALI] app_meta = GX ile ORTAK global KV (surum_kanal + GX'in ext_latest_version'u burada).
        # app_config panel-yerel; app_meta cross-app (GX okur). GX de CREATE eder (idempotent); panel-once boot icin burada da.
        cur.execute("""CREATE TABLE IF NOT EXISTS app_meta (
            k VARCHAR(64) PRIMARY KEY, v TEXT)""")
    raw.commit()


def _mysql_baglan():
    import pymysql
    raw = pymysql.connect(
        host=config.MYSQL_HOST, port=config.MYSQL_PORT, user=config.MYSQL_USER,
        password=config.MYSQL_PASSWORD, database=config.MYSQL_DB, charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor, autocommit=False)
    # [CANLI OKUMA] MySQL varsayilani REPEATABLE READ + uzun omurlu paylasik baglanti = donmus
    # snapshot: baska baglantinin (GX) commit'ledigi satirlar (ext_seen, app_meta) poll'da ancak
    # bir sonraki yerel commit'ten sonra gorunur. READ COMMITTED -> her SELECT en son commit'li
    # veriyi gorur -> admin ~2sn poll gercekten canli. Yazma deseni (execute+commit) aynen kalir.
    with raw.cursor() as _c:
        _c.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
    raw.commit()
    try:
        _merkezi_sema_garanti(raw)
    except Exception as _se:
        # [DAYANIKLILIK] Sema garanti tumuyle patlasa bile baglanti donsun -> app ayakta kalir (public rotalar calisir).
        print("[panel] merkezi sema garanti HATASI (atlandi, app ayakta): %s" % _se, flush=True)
    print("[panel] MERKEZI DB aktif: MySQL %s:%s/%s" % (config.MYSQL_HOST, config.MYSQL_PORT, config.MYSQL_DB), flush=True)
    return _MyConn(raw)


def _sifre_dogrula(saklanan, parola):
    """Merkezi DB'de hash'ler KARISIK: werkzeug (pbkdf2/scrypt) veya bcrypt ($2, eski CY).
    Ikisini de dogrular. Yeni/degisen parolalar werkzeug uretir (generate_password_hash)."""
    h = saklanan or ""
    if not h:
        return False
    try:
        if h[:4] in ("$2a$", "$2b$", "$2y$"):
            import bcrypt
            return bcrypt.checkpw(parola.encode("utf-8"), h.encode("utf-8"))
        return check_password_hash(h, parola)
    except Exception:
        return False


def _auth_db():
    global _AUTH_DB
    if _AUTH_DB is None:
        if config.MERKEZI_DB:
            _AUTH_DB = _mysql_baglan()
            return _AUTH_DB
        try:
            os.makedirs(config.DATA_DIR, exist_ok=True)
        except Exception as e:
            print(f"[auth] veri dizini olusturulamadi ({config.DATA_DIR}): {e}", flush=True)
        _AUTH_DB = sqlite3.connect(config.DB_YOL, check_same_thread=False)
        _AUTH_DB.row_factory = sqlite3.Row
        try:
            _AUTH_DB.execute("PRAGMA journal_mode=WAL")
        except Exception:
            pass
    return _AUTH_DB


def _auth_db_init():
    with _AUTH_LOCK:
        if config.MERKEZI_DB:
            _auth_db()   # baglanirken _merkezi_sema_garanti kolonlari/tablolari idempotent olusturur
            return
        db = _auth_db()
        db.execute("""CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY, pass_hash TEXT, is_admin INTEGER DEFAULT 0,
            p_ext INTEGER DEFAULT 0, p_dl INTEGER DEFAULT 0, p_vx INTEGER DEFAULT 0,
            created REAL, last_seen REAL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS sessions(
            token TEXT PRIMARY KEY, username TEXT, created REAL, last_seen REAL, ua TEXT)""")
        # GoruntuX ile AYNI goc kolonlari (seed uyumu) + YENI p_cy (Canli Yayin kullanma izni).
        for _es_tanim in ("locked INTEGER DEFAULT 0", "ext_version TEXT", "ext_seen REAL",
                          "sec_q TEXT", "sec_a_hash TEXT", "xvid_key TEXT",
                          "xvid_enabled INTEGER DEFAULT 0", "approved INTEGER DEFAULT 1",
                          "p_cy INTEGER DEFAULT 0", "p_cy_rec INTEGER DEFAULT 0", "p_gx INTEGER DEFAULT 1", "p_gx_linkrapor INTEGER DEFAULT 0", "sira INTEGER",
                          "xvid_dev_limit INTEGER DEFAULT 1", "kvkk_onay INTEGER DEFAULT 0", "kvkk_kapsam TEXT",
                          "req_gx INTEGER DEFAULT 0", "req_cy INTEGER DEFAULT 0", "req_acct INTEGER DEFAULT 0",
                          "req_ext INTEGER DEFAULT 0", "req_download INTEGER DEFAULT 0", "req_videox INTEGER DEFAULT 0",
                          "req_cy_rec INTEGER DEFAULT 0", "req_xvid INTEGER DEFAULT 0"):
            try:
                db.execute("ALTER TABLE users ADD COLUMN " + _es_tanim)
            except Exception:
                pass
        db.execute("""CREATE TABLE IF NOT EXISTS xvid_devices(
            username TEXT, dev TEXT, first_seen REAL, last_seen REAL, cnt INTEGER DEFAULT 0,
            PRIMARY KEY(username, dev))""")
        # [SILME KAYIT DEFTERI] Merkezi _merkezi_sema_garanti ile ayni (KVKK-uyumlu: kisisel veri YOK).
        db.execute("""CREATE TABLE IF NOT EXISTS deleted_users(
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
            deleted_at INTEGER NOT NULL, deleted_by TEXT)""")
        # [GENEL AYAR] Merkezi app_config ile ayni (key/value global ayar).
        db.execute("""CREATE TABLE IF NOT EXISTS app_config(
            k TEXT PRIMARY KEY, v TEXT)""")
        # [SURUM KANALI] app_meta = GX ile ortak global KV (dev SQLite'ta da olsun).
        db.execute("CREATE TABLE IF NOT EXISTS app_meta (k TEXT PRIMARY KEY, v TEXT)")
        db.commit()


def _config_get(key, default=None):
    # [GENEL AYAR] app_config'tan tek deger (dual-mode; tablo/satir yoksa best-effort -> default).
    try:
        with _AUTH_LOCK:
            r = _auth_db().execute("SELECT v FROM app_config WHERE k=?", (key,)).fetchone()
        if r is None:
            return default
        v = _row_val(r, "v", None)
        return default if v is None else v
    except Exception as e:
        print(f"[config] okuma hatasi ({key}): {e}", flush=True)
        return default


def _config_set(key, val):
    # [GENEL AYAR] Upsert (dialect-notr: DELETE+INSERT, _AUTH_LOCK altinda atomik -> gunicorn -w1 guvenli).
    with _AUTH_LOCK:
        db = _auth_db()
        db.execute("DELETE FROM app_config WHERE k=?", (key,))
        db.execute("INSERT INTO app_config(k,v) VALUES(?,?)", (key, val))
        db.commit()


def _meta_get(key, default=""):
    # [SURUM KANALI] app_meta = GX ile ORTAK global KV (app_config'tan AYRI tablo; GX surum_kanal'i buradan okur).
    # best-effort: tablo/satir yok veya NULL -> default.
    try:
        with _AUTH_LOCK:
            r = _auth_db().execute("SELECT v FROM app_meta WHERE k=?", (key,)).fetchone()
        if r is None:
            return default
        v = _row_val(r, "v", None)
        return default if v is None else v
    except Exception as e:
        print(f"[meta] okuma hatasi ({key}): {e}", flush=True)
        return default


def _meta_set(key, val):
    # [SURUM KANALI] app_meta upsert (DELETE+INSERT, _AUTH_LOCK atomik). GX ayni tabloyu okur -> flip aninda GX'e yansir.
    with _AUTH_LOCK:
        db = _auth_db()
        db.execute("DELETE FROM app_meta WHERE k=?", (key,))
        db.execute("INSERT INTO app_meta(k,v) VALUES(?,?)", (key, val))
        db.commit()


def _row_locked(row):
    try:
        return bool(row["locked"])
    except Exception:
        return False


def _row_approved(row):
    try:
        v = row["approved"]
        return True if v is None else bool(v)
    except Exception:
        return True


def _row_kvkk(row):
    # KVKK/Gizlilik onayi. Admin MUAF (daima onayli). kvkk_onay = onay epoch'u (>0 = onaylandi);
    # 0 / kolon yok -> onaysiz. Mevcut kullanicilar (kolon DEFAULT 0) -> onaysiz -> portal modali gorur.
    try:
        if bool(row["is_admin"]):
            return True
    except Exception:
        pass
    return bool(_row_val(row, "kvkk_onay", 0))


def _kvkk_apps(row):
    # [KVKK KAPSAM] Kullaniciya ATANMIS onay-gerektiren uygulama anahtarlari (sirali). Admin TUMU (muaf).
    # GX p_gx (default 1), CY p_cy (default 0). Yeni uygulama eklenirse buraya + gate'lere eklenir.
    if row is None:
        return []
    try:
        adm = bool(row["is_admin"])
    except Exception:
        adm = False
    apps = []
    if adm or _row_val(row, "p_cy", 0):
        apps.append("cy")
    if adm or _row_val(row, "p_gx", 1):
        apps.append("gx")
    return sorted(apps)


def _kvkk_kapsam_coz(row):
    # Saklanan kvkk_kapsam "<surum>|<app1,app2>" -> (surum, set(apps)). Yoksa ("", set()).
    raw = _row_val(row, "kvkk_kapsam", "") or ""
    if "|" not in raw:
        return ("", set())
    surum, _, apps = raw.partition("|")
    return (surum, set(a for a in apps.split(",") if a))


def _kvkk_tam(row):
    # [KVKK] Onay GUNCEL mi: SADECE metin surumune bakar (atanmis uygulama kumesine DEGIL).
    # Admin MUAF. Onay bir kez verilmis (kvkk_onay>0) + metin surumu guncel (GIZ_SURUM) -> onayli.
    # Yeni uygulama atanmasi re-onay TETIKLEMEZ; yalniz metin surumu degisince herkes yeniden onaylar.
    try:
        if bool(row["is_admin"]):
            return True
    except Exception:
        pass
    if not bool(_row_val(row, "kvkk_onay", 0)):
        return False
    surum, _onayli = _kvkk_kapsam_coz(row)
    return surum == GIZ_SURUM


def _auth_ad_gecerli(u):
    # [CASE-DUYARLI] Kullanici adlari YALNIZ kucuk harf (a-z0-9_.-). Girdiyi kucuge CEVIRMEYIZ:
    # buyuk harf iceren ad artik GECERSIZ sayilir (RGURLER, RG_IS -> ok=False). Boylece "rgurler"
    # hesabina buyuk harfle girilemez. (Turkce 'İ' zaten regex'e takiliyordu.)
    u = (u or "").strip()
    return bool(re.fullmatch(r"[a-z0-9_.-]{3,32}", u)), u


def _row_val(row, key, default=None):
    try:
        v = row[key]
        return default if v is None else v
    except Exception:
        return default


def _auth_user_dict(row):
    if not row:
        return None
    return {
        "username": row["username"], "is_admin": bool(row["is_admin"]),
        "perms": {"extension": bool(row["p_ext"]), "download": bool(row["p_dl"]),
                  "videox": bool(row["p_vx"]), "canliyayin": bool(_row_val(row, "p_cy", 0)),
                  "canlikayit": bool(_row_val(row, "p_cy_rec", 0)),
                  "goruntux": bool(_row_val(row, "p_gx", 1)),
                  "linkrapor": bool(_row_val(row, "p_gx_linkrapor", 0))},
        "locked": _row_locked(row),
        "approved": _row_approved(row),
        "ext_version": _row_val(row, "ext_version", ""),
        "ext_seen": _row_val(row, "ext_seen", None),
        "xvid_enabled": bool(_row_val(row, "xvid_enabled", 0)),
        "has_xvid_key": bool(_row_val(row, "xvid_key", "")),
        "xvid_dev_limit": _xvid_limit_from_row(row),
        "created": row["created"], "last_seen": row["last_seen"],
    }


def _auth_get_user(username):
    # [CASE-DUYARLI] MySQL varsayilan collation (..._ci) buyuk/kucuk harfi goz ardi eder; o yuzden
    # SQL eslesmesine GUVENME, saklanan adi birebir karsilastir. (Adlar daima kucuk-harf saklanir.)
    with _AUTH_LOCK:
        r = _auth_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if r is not None and r["username"] != username:
        return None
    return r


def _auth_create_user(username, password, is_admin=False, perms=(0, 0, 0), approved=True, canliyayin=False):
    now = time.time()
    with _AUTH_LOCK:
        _auth_db().execute(
            "INSERT INTO users(username,pass_hash,is_admin,p_ext,p_dl,p_vx,created,last_seen,approved,p_cy) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (username, generate_password_hash(password), 1 if is_admin else 0,
             perms[0], perms[1], perms[2], now, now, 1 if approved else 0, 1 if canliyayin else 0))
        _auth_db().commit()


def _auth_set_password(username, new_password):
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET pass_hash=? WHERE username=?",
                           (generate_password_hash(new_password), username))
        _auth_db().commit()


def _auth_norm_cevap(a):
    return " ".join(str(a or "").strip().lower().split())


def _auth_set_security(username, soru, cevap):
    soru = str(soru or "").strip()[:200]
    cv = _auth_norm_cevap(cevap)
    h = generate_password_hash(cv) if cv else ""
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET sec_q=?, sec_a_hash=? WHERE username=?", (soru, h, username))
        _auth_db().commit()


def _auth_get_security_q(username):
    r = _auth_get_user(username)
    if not r:
        return ""
    return _row_val(r, "sec_q", "") or ""


def _auth_verify_security(username, cevap):
    r = _auth_get_user(username)
    if not r:
        return False
    h = _row_val(r, "sec_a_hash", "") or ""
    if not h:
        return False
    return _sifre_dogrula(h, _auth_norm_cevap(cevap))


# -------- Kestirme (iOS video indirme) anahtari + cihaz limiti (GoruntuX ile ayni; merkezi tutulur) --------
def _auth_get_xvid_key(username):
    r = _auth_get_user(username)
    if not r:
        return ""
    return _row_val(r, "xvid_key", "") or ""


def _auth_set_xvid_key(username):
    key = secrets.token_urlsafe(24)
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET xvid_key=? WHERE username=?", (key, username))
        _auth_db().execute("DELETE FROM xvid_devices WHERE username=?", (username,))
        _auth_db().commit()
    return key


def _auth_clear_xvid_key(username):
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET xvid_key='' WHERE username=?", (username,))
        _auth_db().execute("DELETE FROM xvid_devices WHERE username=?", (username,))
        _auth_db().commit()


def _auth_set_xvid_enabled(username, enabled):
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET xvid_enabled=? WHERE username=?",
                           (1 if enabled else 0, username))
        if enabled:
            _auth_clear_req(username, "req_xvid")   # [ERISIM TALEBI] Kestirme izni verildi -> talebi temizle
        _auth_db().commit()


_XVID_CIHAZ_LIMIT = 1   # [KESTIRME CIHAZ] VARSAYILAN cihaz limiti (per-user users.xvid_dev_limit yoksa fallback). Admin per-user degistirir.

# [KESTIRME ICLOUD LINKI] iOS kullanicisi bu linke dokunup kestirmeyi ekler; sonra kestirmedeki 2 "Metin" kutusunu
# doldurur (1: kisisel anahtar, 2: cihaz adi tek-kelime). Link TEK KAYNAK = app_config('xvid_shortcut_url'); admin
# /admin'den girer. Satir yoksa su VARSAYILAN kullanilir; VARSAYILAN BOS -> link girilene kadar 'Ekle' butonu gizli
# (bozuk/bayat link gomulu kalmasin). Kestirme yeniden-paylasilinca link degisir -> admin yeni linki yapistirir.
XVID_SHORTCUT_URL_DEFAULT = ""


def _xvid_limit_from_row(row):
    # [KESTIRME CIHAZ] Kullanici basina cihaz limiti (users.xvid_dev_limit); yok/NULL -> _XVID_CIHAZ_LIMIT. 1..99.
    # Admin -> cihaz limiti yok (daima acik, cok cihaz serbest).
    try:
        if row is not None and _row_val(row, "is_admin", 0):
            return 999
        v = _row_val(row, "xvid_dev_limit", None)
        return _XVID_CIHAZ_LIMIT if v is None else min(99, max(1, int(v)))
    except Exception:
        return _XVID_CIHAZ_LIMIT


def _auth_set_xvid_limit(username, limit):
    # [KESTIRME CIHAZ] Admin: kullanici basina cihaz limitini yaz (1..99). Donus: yazilan limit.
    try:
        lim = min(99, max(1, int(limit)))
    except Exception:
        lim = _XVID_CIHAZ_LIMIT
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET xvid_dev_limit=? WHERE username=?", (lim, username))
        _auth_db().commit()
    return lim


def _xvid_norm_dev(dev):
    d = " ".join(str(dev or "").strip().split())[:60]
    return d or "(bilinmeyen)"


def _xvid_device_count(username):
    with _AUTH_LOCK:
        r = _auth_db().execute("SELECT COUNT(*) AS n FROM xvid_devices WHERE username=?", (username,)).fetchone()
    return (r["n"] if r else 0) or 0


def _xvid_device_list(username):
    with _AUTH_LOCK:
        rows = _auth_db().execute(
            "SELECT dev,last_seen,cnt FROM xvid_devices WHERE username=? ORDER BY last_seen DESC", (username,)).fetchall()
    return [{"dev": r["dev"], "last_seen": r["last_seen"], "cnt": r["cnt"]} for r in rows]


def _xvid_reset_devices(username):
    with _AUTH_LOCK:
        _auth_db().execute("DELETE FROM xvid_devices WHERE username=?", (username,))
        _auth_db().commit()


def _xvid_remove_device(username, dev):
    # [KESTIRME CIHAZ] kullanici kendi tek bir cihazini listeden kaldirir (self-servis); slot bosalir.
    dev = _xvid_norm_dev(dev)
    with _AUTH_LOCK:
        _auth_db().execute("DELETE FROM xvid_devices WHERE username=? AND dev=?", (username, dev))
        _auth_db().commit()


def _auth_verify(username, password):
    r = _auth_get_user(username)
    if not r:
        return False
    return _sifre_dogrula(_row_val(r, "pass_hash", ""), password)


def _auth_touch(username):
    try:
        with _AUTH_LOCK:
            _auth_db().execute("UPDATE users SET last_seen=? WHERE username=?", (time.time(), username))
            _auth_db().commit()
    except Exception:
        pass


def _auth_set_perms(username, extension, download, videox):
    # indirme + videox eklentiye BAGLI (eklenti kapaliyken ikisi de zorla kapali) — GoruntuX kurali.
    if not extension:
        download = False
        videox = False
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET p_ext=?, p_dl=?, p_vx=? WHERE username=?",
                           (1 if extension else 0, 1 if download else 0, 1 if videox else 0, username))
        if extension:
            _auth_clear_req(username, "req_ext")        # [ERISIM TALEBI] izin verildi -> bekleyen talebi temizle
        if download:
            _auth_clear_req(username, "req_download")
        if videox:
            _auth_clear_req(username, "req_videox")
        _auth_db().commit()


def _auth_set_cy(username, enabled):
    # [YENI] Canli Yayin kullanma izni (p_cy) — bagimsiz toggle. Kapali -> kullanici Canli Yayin'da
    # kilit/erisim-yok ekrani gorur (enforcement Canli Yayin tarafinda; panel yalniz izni tutar).
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET p_cy=? WHERE username=?", (1 if enabled else 0, username))
        if enabled:
            _auth_clear_req(username, "req_cy")   # [ERISIM TALEBI] izin verildi -> bekleyen talebi temizle
        _auth_db().commit()


def _auth_set_cy_rec(username, enabled):
    # [CY KAYIT] Canli Yayin KAYIT izni (p_cy_rec) — izlemeden BAGIMSIZ bagimsiz toggle. Kapali -> kullanici
    # CY'de kayit butonunu GORMEZ (enforcement CY istemci tarafinda; panel yalniz izni tutar). Admin daima muaf.
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET p_cy_rec=? WHERE username=?", (1 if enabled else 0, username))
        if enabled:
            _auth_clear_req(username, "req_cy_rec")   # [ERISIM TALEBI] kayit izni verildi -> talebi temizle
        _auth_db().commit()


def _auth_set_gx_linkrapor(username, enabled):
    # [GX LINK RAPORU] Profil taramasi sonuc ekranindaki 'sadece linkler' raporu izni (p_gx_linkrapor) —
    # default kapali, admin daima muaf. Enforcement eklenti istemci tarafinda (buton izinsize gizli); panel
    # yalniz izni tutar. cy_rec deseniyle ayni.
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET p_gx_linkrapor=? WHERE username=?", (1 if enabled else 0, username))
        _auth_db().commit()


def _auth_set_gx(username, enabled):
    # [GX] GörüntüX kullanma izni (p_gx) — ANA erisim anahtari. Kapali -> kullanici goruntux.rgmedya.tr'de
    # erisim-yok gorur (enforcement GX tarafinda). Alt-izinler (p_ext/p_dl/p_vx/xvid) KORUNUR -> GX tekrar
    # acilinca eski hali doner. Yalniz izni tutar; cascade YOK (GX off = salt erisim kapisi).
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET p_gx=? WHERE username=?", (1 if enabled else 0, username))
        if enabled:
            _auth_clear_req(username, "req_gx")   # [ERISIM TALEBI] izin verildi -> bekleyen talebi temizle
        _auth_db().commit()


def _auth_set_sira(order):
    # [SIRALAMA] Elle ozel sira: verilen kullanici-adi listesinde sira = index (0,1,2,...). Listede OLMAYAN
    # (yeni) kullanicilar dokunulmaz -> sira NULL kalir, created ile en altta kalir. Admin is_admin DESC ile
    # zaten en uste sabit; listede olsa da olmasa da ustte kalir.
    with _AUTH_LOCK:
        db = _auth_db()
        for i, uname in enumerate(order):
            db.execute("UPDATE users SET sira=? WHERE username=?", (i, uname))
        db.commit()


def _auth_list_users():
    with _AUTH_LOCK:
        # [SIRALAMA] Oncelik: (1) admin DAIMA en ustte (is_admin DESC); (2) elle verilen ozel sira (sira ASC);
        # (3) sira verilmemis (yeni) kullanicilar created ASC ile EN ALTTA (en yeni en dipte). sira NULL -> grup sonu.
        rows = _auth_db().execute(
            "SELECT * FROM users ORDER BY is_admin DESC, (sira IS NULL) ASC, sira ASC, created ASC"
        ).fetchall()
    out = []
    for r in rows:
        d = _auth_user_dict(r)
        d["xvid_dev_count"] = _xvid_device_count(r["username"])
        d["xvid_dev_limit"] = _xvid_limit_from_row(r)
        d["xvid_devices"] = _xvid_device_list(r["username"])
        # [ERISIM TALEBI] bekleyen talepler (epoch; 0=yok) -> admin satirinda rozet
        d["req_gx"] = int(_row_val(r, "req_gx", 0) or 0)
        d["req_cy"] = int(_row_val(r, "req_cy", 0) or 0)
        d["req_acct"] = int(_row_val(r, "req_acct", 0) or 0)
        d["req_ext"] = int(_row_val(r, "req_ext", 0) or 0)
        d["req_download"] = int(_row_val(r, "req_download", 0) or 0)
        d["req_videox"] = int(_row_val(r, "req_videox", 0) or 0)
        d["req_cy_rec"] = int(_row_val(r, "req_cy_rec", 0) or 0)
        d["req_xvid"] = int(_row_val(r, "req_xvid", 0) or 0)
        out.append(d)
    return out


def _auth_delete_user(username, deleted_by=None):
    # Kullaniciya ait TUM satirlar: users satiri (parola hash, guvenlik sorusu, xvid_key, CY 'streams' JSON,
    # kvkk alanlari) + oturumlar + kestirme cihazlari. KALICI silinir.
    # [ATOMIK] Hepsi TEK transaction + TEK commit; users ONCE silinir -> users silinemezse (hata/0-satir)
    # oturum/cihaz da SILINMEZ (rollback) -> "oturum gitti ama hesap duruyor" yari-durumu OLUSMAZ.
    # Merkezi MySQL'de sessiz basarisizligi yakalamak icin: commit SONRASI users satiri gercekten gitti mi
    # dogrulanir; durmussa RAISE -> cagiran (endpoint) loglar + kullaniciya gercek hatayi dondurur.
    # [SILME KAYIT DEFTERI] Ayni transaction'da deleted_users'a iz yazilir (KVKK-uyumlu: KISISEL VERI YOK ->
    # yalniz kullanici adi + silinme epoch'u + deleted_by actor; self-delete'te deleted_by==username).
    now = int(time.time())
    actor = deleted_by or username
    with _AUTH_LOCK:
        db = _auth_db()
        try:
            db.execute("DELETE FROM users WHERE username=?", (username,))
            db.execute("DELETE FROM sessions WHERE username=?", (username,))
            db.execute("DELETE FROM xvid_devices WHERE username=?", (username,))
            # Kayit defteri BEST-EFFORT: tablo yok/bozuksa SILME yine de tamamlansin (cekirdek > log).
            # MySQL'de tek-statement hatasi transaction'i poison ETMEZ -> sonraki commit silmeleri yazar.
            try:
                db.execute("INSERT INTO deleted_users(username, deleted_at, deleted_by) VALUES(?,?,?)",
                           (username, now, actor))
            except Exception as _le:
                try:
                    print("[panel delete] kayit defteri yazilamadi (" + str(username) + "): " + repr(_le), flush=True)
                except Exception:
                    pass
            db.commit()
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
            raise
    # Dogrulama kilit DISINDA (_auth_get_user kendi _AUTH_LOCK'ini alir -> deadlock olmasin).
    if _auth_get_user(username) is not None:
        raise RuntimeError("users satiri commit sonrasi hala var (DELETE etkisiz): " + str(username))


def _auth_set_locked(username, locked):
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET locked=? WHERE username=?", (1 if locked else 0, username))
        if not locked:
            _auth_clear_req(username, "req_acct")   # [ERISIM TALEBI] kilit acildi -> hesap talebini temizle
        _auth_db().commit()


def _auth_set_approved(username, approved):
    with _AUTH_LOCK:
        _auth_db().execute("UPDATE users SET approved=? WHERE username=?", (1 if approved else 0, username))
        if approved:
            _auth_clear_req(username, "req_acct")   # [ERISIM TALEBI] onaylandi -> hesap talebini temizle
        _auth_db().commit()


# [ERISIM TALEBI] Kullanicinin atanmamis uygulama (req_gx/req_cy) ya da hesabi (req_acct: kilit/onay)
# icin yoneticiye gonderdigi talep. Epoch yazilir (0=yok); admin ilgili izni acinca temizlenir.
_REQ_KOLONLAR = ("req_gx", "req_cy", "req_acct", "req_ext", "req_download", "req_videox", "req_cy_rec", "req_xvid")


def _auth_set_req(username, col, ts):
    # Talep epoch'u yaz. Caller _AUTH_LOCK TUTMAZ (bu uc API'den cagrilir). Kolon yoksa sessiz gec.
    if col not in _REQ_KOLONLAR:
        return
    with _AUTH_LOCK:
        try:
            _auth_db().execute("UPDATE users SET " + col + "=? WHERE username=?", (int(ts), username))
            _auth_db().commit()
        except Exception:
            pass


def _auth_clear_req(username, col):
    # Talep bayragini sifirla. Caller _AUTH_LOCK'u ZATEN tutar (set_cy/gx/locked/approved icinden) -> burada ac/kapa YOK.
    if col not in _REQ_KOLONLAR:
        return
    try:
        _auth_db().execute("UPDATE users SET " + col + "=0 WHERE username=?", (username,))
    except Exception:
        pass   # [DAYANIKLILIK] kolon yoksa izin UPDATE'i yine de islenir


def _auth_set_kvkk(username, ts=None):
    # KVKK/Gizlilik onayini kaydet: onay epoch'u + KAPSAM ("<surum>|<apps>"). Kapsam onay anindaki metin
    # surumu + atanmis uygulamalari tutar -> surum veya uygulama degisince re-onay. Kolon yoksa geriye-donuk.
    if ts is None:
        ts = time.time()
    try:
        kapsam = GIZ_SURUM + "|" + ",".join(_kvkk_apps(_auth_get_user(username)))
    except Exception:
        kapsam = GIZ_SURUM + "|"
    try:
        with _AUTH_LOCK:
            _auth_db().execute("UPDATE users SET kvkk_onay=?, kvkk_kapsam=? WHERE username=?", (int(ts), kapsam, username))
            _auth_db().commit()
        return True
    except Exception as e:
        # [DAYANIKLILIK] kvkk_kapsam kolonu yoksa (eski sema) -> yalniz kvkk_onay yaz.
        try:
            with _AUTH_LOCK:
                _auth_db().execute("UPDATE users SET kvkk_onay=? WHERE username=?", (int(ts), username))
                _auth_db().commit()
            return True
        except Exception as e2:
            try:
                print("[panel kvkk] onay yazilamadi: " + str(e2), flush=True)
            except Exception:
                pass
            return False


def _auth_new_session(username, ua=""):
    tok = secrets.token_urlsafe(32)
    now = time.time()
    with _AUTH_LOCK:
        _auth_db().execute("INSERT INTO sessions(token,username,created,last_seen,ua) VALUES(?,?,?,?,?)",
                           (tok, username, now, now, (ua or "")[:200]))
        # [TEK CIHAZ] rgurler (admin) HARIC: yeni oturum digerlerini duser (son giris kazanir).
        if username != GX_ADMIN_KULLANICI:
            _auth_db().execute("DELETE FROM sessions WHERE username=? AND token!=?", (username, tok))
        _auth_db().commit()
    return tok


def _auth_session_user(token):
    if not token:
        return None
    with _AUTH_LOCK:
        s = _auth_db().execute("SELECT username FROM sessions WHERE token=?", (token,)).fetchone()
        if not s:
            return None
        u = _auth_db().execute("SELECT * FROM users WHERE username=?", (s["username"],)).fetchone()
    return u


def _auth_delete_session(token):
    if not token:
        return
    with _AUTH_LOCK:
        _auth_db().execute("DELETE FROM sessions WHERE token=?", (token,))
        _auth_db().commit()


def _auth_delete_all_sessions(username):
    try:
        with _AUTH_LOCK:
            _auth_db().execute("DELETE FROM sessions WHERE username=?", (username,))
            _auth_db().commit()
    except Exception:
        pass


# [GUVENLIK SORUSU] forgot/reset brute-force korumasi (bellek-ici; -w1).
_FORGOT_DENEME = {}
_FORGOT_LIMIT = 5
_FORGOT_PENCERE = 900.0


def _forgot_rate_limited(username):
    now = time.time()
    with _AUTH_LOCK:
        lst = [t for t in _FORGOT_DENEME.get(username, []) if now - t < _FORGOT_PENCERE]
        _FORGOT_DENEME[username] = lst
        return len(lst) >= _FORGOT_LIMIT


def _forgot_rate_register(username):
    with _AUTH_LOCK:
        _FORGOT_DENEME.setdefault(username, []).append(time.time())


def _forgot_rate_clear(username):
    with _AUTH_LOCK:
        _FORGOT_DENEME.pop(username, None)


# ------------------------------- JWT + CEREZ (SSO) -------------------------------
def _jwt_encode(username, jti):
    now = int(time.time())
    return _pyjwt.encode({"sub": username, "jti": jti, "iat": now, "exp": now + SSO_MAXAGE},
                         SSO_SECRET, algorithm=JWT_ALG)


def _jwt_decode(token):
    try:
        return _pyjwt.decode(token, SSO_SECRET, algorithms=[JWT_ALG])
    except Exception:
        return None


def _auth_secure_req():
    # Cloudflare arkasinda request.is_secure yanlis olabilir -> X-Forwarded-Proto bak.
    try:
        xf = (request.headers.get("X-Forwarded-Proto") or "").lower()
        if xf:
            return "https" in xf
        return bool(request.is_secure)
    except Exception:
        return False


def _cookie_kw():
    sec = _auth_secure_req()
    kw = dict(httponly=True, secure=sec, samesite=("None" if sec else "Lax"), path="/")
    if SSO_DOMAIN:
        kw["domain"] = SSO_DOMAIN
    return kw


def _auth_set_cookie(resp, username, jti):
    # .rgmedya.tr alanina imzali JWT cerezi (sso_session) yaz -> tum alt alanlar okur.
    try:
        kw = _cookie_kw()
        kw["max_age"] = SSO_MAXAGE
        resp.set_cookie(SSO_COOKIE, _jwt_encode(username, jti), **kw)
    except Exception:
        pass
    return resp


def _auth_clear_cookie(resp):
    try:
        kw = _cookie_kw()
        kw["max_age"] = 0
        resp.set_cookie(SSO_COOKIE, "", **kw)
    except Exception:
        pass
    return resp


def _cookie_jti():
    try:
        raw = request.cookies.get(SSO_COOKIE)
    except Exception:
        raw = None
    if not raw:
        return None
    claims = _jwt_decode(raw)
    return claims.get("jti") if claims else None


def _auth_current():
    # sso_session JWT cerezinden gecerli kullaniciyi (sqlite Row) cozer; yoksa None.
    return _auth_session_user(_cookie_jti())


def _auth_bootstrap_admin():
    # rgurler admin: ilk kurulum ADMIN_SIFRE ile olustur; sonraki acilislar admin+izin garanti (PAROLA KORUNUR).
    # Acil sifirlama: .env ADMIN_SIFRE_RESET=1 (+ADMIN_SIFRE) -> parola zorla cekilir.
    sifre = os.environ.get("ADMIN_SIFRE")
    sifirla = str(os.environ.get("ADMIN_SIFRE_RESET", "")).strip().lower() in ("1", "true", "yes", "evet", "on", "zorla")
    try:
        r = _auth_get_user(GX_ADMIN_KULLANICI)
        if not r:
            if sifre:
                _auth_create_user(GX_ADMIN_KULLANICI, sifre, is_admin=True, perms=(1, 1, 1), canliyayin=True)
                print("[auth] admin hesabi (rgurler) olusturuldu (ADMIN_SIFRE).", flush=True)
            else:
                print("[auth] UYARI: rgurler yok ve ADMIN_SIFRE tanimli degil -> admin kurulamadi.", flush=True)
        else:
            with _AUTH_LOCK:
                _auth_db().execute(
                    "UPDATE users SET is_admin=1, p_ext=1, p_dl=1, p_vx=1, p_cy=1, approved=1 WHERE username=?",
                    (GX_ADMIN_KULLANICI,))
                if sifre and sifirla:
                    _auth_db().execute("UPDATE users SET pass_hash=? WHERE username=?",
                                       (generate_password_hash(sifre), GX_ADMIN_KULLANICI))
                    print("[auth] admin parolasi ADMIN_SIFRE_RESET ile SIFIRLANDI (bayragi .env'den kaldirin).", flush=True)
                _auth_db().commit()
    except Exception as e:
        print(f"[auth] admin bootstrap hatasi: {e}", flush=True)


# =====================================================================================
#                                  SAYFALAR + SURUM
# =====================================================================================
LOGIN_PAGE = _asset_oku("pages/login.html")
PORTAL_PAGE = _asset_oku("pages/portal.html")
ADMIN_PAGE = _asset_oku("pages/admin.html")
AYARLAR_PAGE = _asset_oku("pages/ayarlar.html")

# [GIZLILIK — TEK KAYNAK] KVKK/Gizlilik metni tek partial'dan; <!--GIZLILIK_ICERIK--> yer-tutucusu olan
# sayfalara (ayarlar #gizlilik + portal onay modali + login kayit modali) modul yuklenirken gomulur.
GIZLILIK_ICERIK = _asset_oku("pages/_gizlilik_icerik.html")
# [KVKK SURUM] Metin surumu partial'daki data-giz-surum'den (TEK KAYNAK). Metin degisince bump edilir ->
# herkes yeniden onaylar. kvkk_kapsam = "<GIZ_SURUM>|<apps>" saklanir; re-onay YALNIZ metin surumu degisince
# (apps kismi artik sadece denetim/kayit; yeni uygulama atamasi re-onay tetiklemez).
_giz_m = re.search(r'data-giz-surum="([^"]+)"', GIZLILIK_ICERIK)
GIZ_SURUM = _giz_m.group(1) if _giz_m else "0"
LOGIN_PAGE = LOGIN_PAGE.replace("<!--GIZLILIK_ICERIK-->", GIZLILIK_ICERIK)
PORTAL_PAGE = PORTAL_PAGE.replace("<!--GIZLILIK_ICERIK-->", GIZLILIK_ICERIK)
AYARLAR_PAGE = AYARLAR_PAGE.replace("<!--GIZLILIK_ICERIK-->", GIZLILIK_ICERIK)

# [TOOLTIP — TEK KAYNAK] Tema-uyumlu ozel tooltip (native 'title' yerine body'ye yuzen balon). pages/_tooltip.html
# partial'i her servis edilen sayfaya </body> ONCESI enjekte edilir (GIZLILIK deseniyle ayni). GX #ed-tip + CY
# #cy-tip ile AYNI davranis; kendine-yeten palet (login dark-only -> koyu; digerleri body.light-theme ile acilir).
TOOLTIP_PARTIAL = _asset_oku("pages/_tooltip.html")
def _tt_enjekte(h):
    try:
        return h.replace("</body>", TOOLTIP_PARTIAL + "</body>", 1)
    except Exception:
        return h
LOGIN_PAGE = _tt_enjekte(LOGIN_PAGE)
PORTAL_PAGE = _tt_enjekte(PORTAL_PAGE)
ADMIN_PAGE = _tt_enjekte(ADMIN_PAGE)
AYARLAR_PAGE = _tt_enjekte(AYARLAR_PAGE)

# [DURUM EKRANI — TEK SABLON] kilitli / onay-bekliyor / erisim-yok hepsi pages/durum.html'den
# uretilir (ortak iskelet + token). Aksan (kirmizi/mavi), ikon, metin, aksiyon ve canli-poll burada.
_DURUM_SABLON = _tt_enjekte(_asset_oku("pages/durum.html"))
_DURUM_IKON = {
    "kilit": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
    "saat": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    "giris-yok": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="5.6" y1="5.6" x2="18.4" y2="18.4"/></svg>',
}
_DURUM_KIRMIZI = {"bg": "rgba(243,33,46,0.14)", "bd": "rgba(243,33,46,0.42)", "fg": "#ff5a63", "glow": "rgba(243,33,46,0.10)"}
_DURUM_MAVI = {"bg": "rgba(29,155,240,0.14)", "bd": "rgba(29,155,240,0.42)", "fg": "#4fb0f5", "glow": "rgba(29,155,240,0.09)"}

_CIKIS_JS = ('function _cikisYap(){ fetch("/api/auth/logout",{method:"POST",credentials:"same-origin"})'
             '.then(function(){ location.replace("/login"); }).catch(function(){ location.replace("/login"); }); }')
_AKSIYON_CIKIS = '<button type="button" class="durum-btn hayalet" onclick="_cikisYap()">Çıkış yap</button>'
_AKSIYON_PANELE_DON = ('<a class="durum-btn dolgulu" href="/?hub=1"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" '
                       'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="19" y1="12" x2="5" y2="12"/>'
                       '<polyline points="12 5 5 12 12 19"/></svg>Panele dön</a>')

# [ERISIM TALEBI] Durum ekranlarindan (kilit/onay) yoneticiye "ac" talebi gonderir (same-origin POST). Buton
# basariyla "Talebiniz iletildi ✓" olur; admin ilgili izni/kilidi acinca mevcut 4sn poll ekrani yeniler.
_TALEP_JS = ('function _talepGonder(app, btn){ if(btn){ btn.disabled = true; } '
             'fetch("/api/auth/talep",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},'
             'body:JSON.stringify({app:app})}).then(function(r){ return r.json(); }).then(function(j){ '
             'if(j && j.ok){ if(btn){ btn.textContent = "Talebiniz iletildi ✓"; btn.classList.add("iletildi"); } } '
             'else if(btn){ btn.disabled = false; } }).catch(function(){ if(btn){ btn.disabled = false; } }); }')
_AKSIYON_TALEP_ACCT = ('<button type="button" class="durum-btn dolgulu" onclick="_talepGonder(\'acct\', this)">'
                       '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
                       'stroke-linejoin="round"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/>'
                       '<path d="M13.7 21a2 2 0 0 1-3.4 0"/></svg>Yöneticiden hesabımı açmasını iste</button>')


def _durum_doldur(*, title, ikon, renk, rozet, icerik_html, aksiyon_html, script=""):
    h = _DURUM_SABLON
    h = h.replace("__TITLE__", title).replace("__GLOW__", renk["glow"])
    h = h.replace("__ROZET_BG__", renk["bg"]).replace("__ROZET_BD__", renk["bd"]).replace("__ROZET_FG__", renk["fg"])
    h = h.replace("__IKON__", ikon).replace("__ROZET__", rozet)
    h = h.replace("__ICERIK__", icerik_html).replace("__AKSIYON__", aksiyon_html)
    h = h.replace("__POLL__", ("<script>" + script + "</script>") if script else "")
    return h


_POLL_KILIT = (_CIKIS_JS + ' function _kilitYokla(){ fetch("/api/auth/me",{credentials:"same-origin"})'
               '.then(function(r){ return r.json(); }).then(function(d){ if(!(d && d.loggedIn && d.locked)){ location.reload(); } })'
               '.catch(function(){}); } setInterval(_kilitYokla, 4000);')
_POLL_ONAY = (_CIKIS_JS + ' function _onayYokla(){ fetch("/api/auth/me",{credentials:"same-origin"})'
              '.then(function(r){ return r.json(); }).then(function(d){ if(!(d && d.loggedIn && d.approved===false)){ location.reload(); } })'
              '.catch(function(){}); } setInterval(_onayYokla, 4000);')

LOCKED_PAGE = _durum_doldur(
    title="Hesap kilitli", ikon=_DURUM_IKON["kilit"], renk=_DURUM_KIRMIZI, rozet="Hesap kilitli",
    icerik_html=('<p class="durum-baslik">Hesabınız yönetici tarafından kilitlendi.</p>'
                 '<p class="durum-aciklama">Panel erişiminiz geçici olarak durduruldu. Erişiminiz yeniden açıldığında '
                 'bu sayfa kendiliğinden panele dönecektir. Sorularınız için yöneticinizle iletişime geçebilirsiniz.</p>'),
    aksiyon_html=(_AKSIYON_TALEP_ACCT + _AKSIYON_CIKIS), script=(_POLL_KILIT + _TALEP_JS))

PENDING_PAGE = _durum_doldur(
    title="Hesap onay bekliyor", ikon=_DURUM_IKON["saat"], renk=_DURUM_MAVI, rozet="Hesabın onay bekliyor",
    icerik_html=('<p class="durum-baslik">Aramıza hoş geldin! 👋</p>'
                 '<p class="durum-aciklama">Hesabın başarıyla oluşturuldu. Paneli kullanabilmen için hesabının '
                 'yönetici tarafından onaylanması gerekiyor.</p>'
                 '<p class="durum-aciklama">Yöneticin hesabını etkinleştirip erişim izinlerini tanımladığında bu sayfa '
                 'kendiliğinden panele dönecek — bu ekranı açık bırakman yeterli. Onay genellikle kısa sürer.</p>'),
    aksiyon_html=(_AKSIYON_TALEP_ACCT + _AKSIYON_CIKIS), script=(_POLL_ONAY + _TALEP_JS))


def _erisim_yok_sayfa(baslik, aciklama, badge="Erişim yok"):
    return _durum_doldur(
        title="Erişim yok", ikon=_DURUM_IKON["giris-yok"], renk=_DURUM_KIRMIZI, rozet=badge,
        icerik_html=('<p class="durum-baslik">' + baslik + '</p>'
                     '<p class="durum-aciklama">' + aciklama + '</p>'),
        aksiyon_html=_AKSIYON_PANELE_DON, script="")


def _panel_surum_hesapla():
    # Basit surum damgasi (deploy sonrasi "yeni surum" toast'i icin ileride). app.py + pages hash'i.
    h = hashlib.sha256()
    try:
        with open(os.path.abspath(__file__), "rb") as f:
            h.update(f.read())
        pdir = os.path.join(_ASSET_DIR, "pages")
        for ad in sorted(os.listdir(pdir)):
            with open(os.path.join(pdir, ad), "rb") as f:
                h.update(f.read())
    except Exception:
        pass
    return h.hexdigest()[:10]


PANEL_SURUM = _panel_surum_hesapla()


# =====================================================================================
#                                  GATE + BASLATMA
# =====================================================================================
_AUTH_PUBLIC_TAM = {
    "/login", "/api/auth/login", "/api/auth/register", "/api/auth/me", "/api/auth/exists",
    "/api/auth/logout", "/api/auth/forgot/question", "/api/auth/forgot/reset",
    "/api/auth/talep",   # [ERISIM TALEBI] kilitli/onay/izinsiz kullanici da erisir; uc kendi oturumunu dogrular
    "/saglik", "/favicon.ico",
}


def _auth_public_path(p):
    if p in _AUTH_PUBLIC_TAM:
        return True
    if p.endswith((".js", ".css", ".png", ".ico", ".webmanifest", ".svg", ".woff", ".woff2", ".ttf")):
        return True
    return False


def _auth_login_redirect():
    rr = Response(status=302)
    rr.headers["Location"] = "/login"
    return rr


@app.before_request
def _auth_gate():
    if not GX_AUTH_ZORUNLU:
        return None
    try:
        p = request.path or "/"
    except Exception:
        return None
    if request.method == "OPTIONS":
        return None
    if _auth_public_path(p):
        return None
    user = _auth_current()
    # Admin sayfasi + admin uclari -> admin SART (kilitli ise de reddet).
    if p == "/admin" or p.startswith("/api/admin/"):
        if not user:
            return _auth_login_redirect() if p == "/admin" else (jsonify({"error": "giris gerekli"}), 401)
        if _row_locked(user):
            if p.startswith("/api/"):
                return jsonify({"error": "Hesabınız kilitli.", "locked": True, "loggedIn": True}), 403
            return Response(LOCKED_PAGE, mimetype="text/html")
        if not user["is_admin"]:
            if p.startswith("/api/"):
                return (jsonify({"error": "Yetkisiz"}), 403)
            return Response(_erisim_yok_sayfa(
                "Bu sayfaya erişim izniniz yok.",
                "Yönetim paneline yalnızca yöneticiler erişebilir.",
                "Yetkisiz erişim"
            ), mimetype="text/html", status=403)
        return None
    if user:
        if _row_locked(user):
            if p.startswith("/api/"):
                return jsonify({"error": "Hesabınız kilitli.", "locked": True, "loggedIn": True}), 403
            return Response(LOCKED_PAGE, mimetype="text/html")
        if not user["is_admin"] and not _row_approved(user):
            if p.startswith("/api/"):
                return jsonify({"error": "Hesabınız onay bekliyor.", "pending": True, "loggedIn": True}), 403
            return Response(PENDING_PAGE, mimetype="text/html")
        return None
    if p.startswith("/api/"):
        return jsonify({"error": "giris gerekli", "loggedIn": False}), 401
    return _auth_login_redirect()


try:
    _auth_db_init()
    _auth_bootstrap_admin()
except Exception as _auth_e:
    print(f"[auth] baslatma hatasi: {_auth_e}", flush=True)


@app.after_request
def _add_header(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "-1"
    # [SSO CORS] Apps (goruntux/canliyayin alt alanlari) panel /api/auth/me'yi credentials ile yoklar.
    # Yalniz bilinen rgmedya.tr alt alanlarina + localhost'a izin (Origin yansit + credentials).
    try:
        origin = request.headers.get("Origin") or ""
        if origin and _cors_izinli(origin):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            v = response.headers.get("Vary")
            response.headers["Vary"] = (v + ", Origin") if v else "Origin"
    except Exception:
        pass
    return response


def _cors_izinli(origin):
    o = origin.lower()
    if o.endswith(".rgmedya.tr") or o == "https://rgmedya.tr":
        return True
    if "://localhost" in o or "://127.0.0.1" in o:
        return True
    return False


# =====================================================================================
#                                     ROUTES
# =====================================================================================
@app.route("/saglik", methods=["GET"])
def saglik():
    return jsonify({"ok": True, "servis": "panel", "surum": PANEL_SURUM})


# [FAVICON] Panel kimligi = A baslatici logosu (markasiz soyut amblem). SVG; /favicon.ico ve
# sayfa head'lerindeki <link rel=icon href=/logos/panel.svg> ayni dosyayi gosterir.
_FAVICON_SVG = _asset_oku("logos/panel.svg")


@app.route("/favicon.ico", methods=["GET"])
def favicon():
    resp = Response(_FAVICON_SVG, mimetype="image/svg+xml")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


# [LOGO] Portal kart logolari (uygulamalarin orijinal ikonlari). assets/logos/ altindan servis.
# Yalniz .png/.svg allowlist + path-traversal guard; uzun cache. Uzanti .png/.svg oldugundan
# _auth_public_path zaten girissiz erisime izin verir (logolar login oncesi de yuklenebilir).
_LOGO_DIR = os.path.join(_ASSET_DIR, "logos")


@app.route("/logos/<path:fn>", methods=["GET"])
def logos(fn):
    if "/" in fn or "\\" in fn or ".." in fn or not fn.lower().endswith((".png", ".svg")):
        return ("", 404)
    try:
        resp = send_from_directory(_LOGO_DIR, fn)
        resp.headers["Cache-Control"] = "public, max-age=86400"
        return resp
    except Exception:
        return ("", 404)


@app.route("/login", methods=["GET"])
def login_page():
    return Response(LOGIN_PAGE, mimetype="text/html; charset=utf-8")


@app.route("/", methods=["GET"])
def index():
    # Portal: giris sonrasi uygulama listesi. (Gate girissizi /login'e atar.)
    row = _auth_current()
    ud = _auth_user_dict(row) if row else None
    kartlar = []
    _admin = bool(ud and ud["is_admin"])
    erisilebilir_sayi = 0
    for a in config.UYGULAMALAR:
        gate = a.get("gate", "all")
        # [SILIK KART] Izin yoksa kart GIZLENMEZ -> silik + "Erişim izniniz yok" rozetiyle gosterilir
        # (erisim:false) ve yine tiklanir; kullanici o uygulamaya gidip talep eder. ISTISNA: "admin"
        # gate'li arac (Hesabını Bil) yalniz admine gorunur, kullaniciya silik GOSTERILMEZ (talep edilmez).
        if gate == "admin":
            if not _admin:
                continue
            erisim = True
        elif gate.startswith("perm:"):
            kolon = gate.split(":", 1)[1]            # ornek p_cy
            erisim = _admin or bool(ud and _row_val(row, kolon, 0))
        elif gate.startswith("anyperm:"):
            kolonlar = [k.strip() for k in gate.split(":", 1)[1].split(",") if k.strip()]
            erisim = _admin or bool(ud and any(_row_val(row, k, 0) for k in kolonlar))
        else:                                        # "all" -> tum onayli kullanicilar
            erisim = bool(ud)
        if not ud:
            continue
        if erisim:
            erisilebilir_sayi += 1
        kartlar.append({"ad": a["ad"], "url": a["url"], "aciklama": a.get("aciklama", ""),
                        "logo": a.get("logo", ""), "erisim": bool(erisim)})
    # [TEK UYGULAMA OTO-YÖNLENDİR] Admin olmayan kullanicinin TAM 1 ERISILEBILIR uygulamasi varsa portal'i
    # atla, dogrudan ona git (silik kartlar sayilmaz). Pildeki "Panel" butonu ?hub=1 ekler -> portal zorlanir
    # (kullanici atanmamis uygulamalari/silik kartlari gorebilsin). (Hesap kilitli ise buraya ulasmaz -> locked.)
    # [KVKK] Onay vermemis kullanici tek-uygulama olsa bile portal'a DUSMELI (onay modalini gorsun).
    if (ud and not _admin and getattr(config, "TEK_PANEL_OTOYON", True)
            and erisilebilir_sayi == 1 and _kvkk_tam(row) and not request.args.get("hub")):
        hedef = next((k["url"] for k in kartlar if k.get("erisim")), "")
        if hedef:
            return redirect(hedef, code=302)
    # [CANLI PORTAL] Kart-etkileyen izin imzasi (/api/auth/me ile AYNI degerler): admin|GX(p_gx)|CY(p_cy).
    # Istemci poll'de bu imza degisirse (admin program atadi/kaldirdi) portal F5'siz reload eder.
    # ⚠ Yeni uygulama/gate eklenirse hem burayi hem portal.html kartImza()'yi guncelle.
    _gx_gorunur = _admin or bool(ud and _row_val(row, "p_gx", 1))
    _cy_gorunur = _admin or bool(ud and _row_val(row, "p_cy", 0))
    veri = {
        "username": (ud["username"] if ud else ""),
        "isAdmin": bool(ud and ud["is_admin"]),
        "apps": kartlar,
        "sig": "{}|{}|{}".format(int(_admin), int(_gx_gorunur), int(_cy_gorunur)),
        "kvkkOnay": bool(row and _kvkk_tam(row)),   # [KVKK] false -> portal onay modali (surum/uygulama kapsami dahil; admin muaf)
        "build": PANEL_SURUM,
    }
    html = PORTAL_PAGE.replace("</head>",
                               "<script>window.__panel=" + json.dumps(veri, ensure_ascii=False) + ";</script></head>", 1)
    return Response(html, mimetype="text/html; charset=utf-8")


@app.route("/admin", methods=["GET"])
def admin_page():
    html = ADMIN_PAGE.replace("</head>",
                              "<script>window.__gxAppBuild=" + json.dumps(PANEL_SURUM) + ";</script></head>", 1)
    return Response(html, mimetype="text/html; charset=utf-8")


@app.route("/ayarlar", methods=["GET"])
def ayarlar_page():
    # [ORTAK AYARLAR] Tek merkezi hesap ayarlari: sifre + guvenlik sorusu (SSO ile panel+goruntux+canli-yayin
    # hepsini kapsar) + Kestirme anahtari + GoruntuX Kilavuz/Gizlilik. __gxUser: senkron gate + Kilavuz izin kapisi.
    row = _auth_current()
    ud = _auth_user_dict(row) if row else None
    gxu = {
        "isAdmin": bool(ud and ud["is_admin"]),
        "perms": {
            "extension": bool(ud and ud["perms"]["extension"]),
            "download": bool(ud and ud["perms"]["download"]),
            "videox": bool(ud and ud["perms"]["videox"]),
        },
        "xvidOn": bool(ud and (ud["xvid_enabled"] or ud["is_admin"])),
        # [ERISIM TALEBI] Bekleyen talepler (senkron ilk-render: Kilavuz butonu flash'siz dogru acilir). /api/auth/me
        # 'req' ile ayni; admin -> bos. Admin IPTAL edince sonraki /me gate'inde false olur -> buton geri aktif.
        "req": ({
            "ext": bool(int(_row_val(row, "req_ext", 0) or 0)),
            "download": bool(int(_row_val(row, "req_download", 0) or 0)),
            "videox": bool(int(_row_val(row, "req_videox", 0) or 0)),
            "xvid": bool(int(_row_val(row, "req_xvid", 0) or 0)),
        } if (row and not (ud and ud["is_admin"])) else {}),
    }
    enjekte = ("<script>window.__gxUser=" + json.dumps(gxu, ensure_ascii=False)
               + ";window.__gxXvidLimit=" + json.dumps((ud or {}).get("xvid_dev_limit", _XVID_CIHAZ_LIMIT))
               + ";window.__gxXvidShortcutUrl=" + json.dumps(_config_get("xvid_shortcut_url", XVID_SHORTCUT_URL_DEFAULT) or "")
               + ";window.__gxAppBuild=" + json.dumps(PANEL_SURUM) + ";</script></head>")
    html = AYARLAR_PAGE.replace("</head>", enjekte, 1)
    return Response(html, mimetype="text/html; charset=utf-8")


# ------------------------------- AUTH UCLARI -------------------------------
@app.route("/api/auth/register", methods=["POST"])
def api_auth_register():
    d = request.get_json(silent=True) or {}
    ok, u = _auth_ad_gecerli(d.get("username"))
    pw = str(d.get("password") or "")
    if not ok:
        return jsonify({"ok": False, "error": "Kullanıcı adı 3-32 karakter ve yalnız küçük harf olmalı (a-z, rakam, . _ -)."}), 400
    if len(pw) < 6:
        return jsonify({"ok": False, "error": "Parola en az 6 karakter olmalı."}), 400
    sec_q = str(d.get("sec_q") or "").strip()
    sec_a = str(d.get("sec_a") or "")
    if not sec_q:
        return jsonify({"ok": False, "error": "Güvenlik sorusu gerekli."}), 400
    if len(_auth_norm_cevap(sec_a)) < 2:
        return jsonify({"ok": False, "error": "Güvenlik cevabı en az 2 karakter olmalı."}), 400
    if not d.get("kvkk"):
        return jsonify({"ok": False, "error": "Gizlilik ve KVKK Aydınlatma Metni'ni onaylamanız gerekli."}), 400
    if u == GX_ADMIN_KULLANICI or _auth_get_user(u):
        return jsonify({"ok": False, "error": "Bu kullanıcı adı alınmış."}), 409
    try:
        # default-deny + ONAY BEKLIYOR (admin onaylayana dek portal yok; izinleri admin verir).
        _auth_create_user(u, pw, is_admin=False, perms=(0, 0, 0), approved=False, canliyayin=False)
    except Exception:
        return jsonify({"ok": False, "error": "Kayıt başarısız (kullanıcı adı alınmış olabilir)."}), 409
    try:
        _auth_set_security(u, sec_q, sec_a)
    except Exception:
        pass
    _auth_set_kvkk(u)   # [KVKK] kayitta onayladi -> tekrar modal gostermeye gerek yok
    tok = _auth_new_session(u, request.headers.get("User-Agent", ""))
    _auth_touch(u)
    return _auth_set_cookie(jsonify({"ok": True, "username": u}), u, tok)


@app.route("/api/auth/kvkk-onay", methods=["POST"])
def api_auth_kvkk_onay():
    # [KVKK] Mevcut kullanici portal modalindan onaylar -> onay epoch'u kaydedilir (yumusak kilit acilir).
    r = _auth_current()
    if not r:
        return jsonify({"ok": False, "error": "Oturum yok."}), 401
    if not _auth_set_kvkk(r["username"]):
        return jsonify({"ok": False, "error": "Onay kaydedilemedi."}), 500
    return jsonify({"ok": True})


@app.route("/api/auth/talep", methods=["POST"])
def api_auth_talep():
    # [ERISIM TALEBI] Kullanici, atanmamis bir uygulamanin (app:"gx"|"cy") ya da hesabinin
    # (app:"acct" -> kilit/onay) yoneticice acilmasini ister. Public-path (kilitli/onay/izinsiz
    # kullanici da erisir) ama oturum SART. Admin -> no-op. Yalniz ANLAMLI talep yazilir (zaten
    # erisimli/acik ise yazmaz). Caprazorigin GX/CY erisim-yok ekranlarindan da cagrilir -> CORS after_request'te.
    row = _auth_current()
    if not row:
        return jsonify({"ok": False, "error": "Oturum yok."}), 401
    if bool(row["is_admin"]):
        return jsonify({"ok": True})   # admin zaten her seye erisir -> talep anlamsiz
    d = request.get_json(silent=True) or {}
    app_key = (d.get("app") or "").strip().lower()
    u = row["username"]
    now = int(time.time())
    if app_key == "gx":
        if _row_val(row, "p_gx", 1):
            return jsonify({"ok": True})   # zaten erisimli
        _auth_set_req(u, "req_gx", now)
    elif app_key == "cy":
        if _row_val(row, "p_cy", 0):
            return jsonify({"ok": True})
        _auth_set_req(u, "req_cy", now)
    elif app_key == "acct":
        if not (_row_locked(row) or not _row_approved(row)):
            return jsonify({"ok": True})   # hesap zaten acik/onayli
        _auth_set_req(u, "req_acct", now)
    elif app_key == "ext":
        if _row_val(row, "p_ext", 0):
            return jsonify({"ok": True})   # eklenti izni zaten var
        _auth_set_req(u, "req_ext", now)
    elif app_key == "download":
        if _row_val(row, "p_dl", 0):
            return jsonify({"ok": True})
        _auth_set_req(u, "req_download", now)
    elif app_key == "videox":
        if _row_val(row, "p_vx", 0):
            return jsonify({"ok": True})
        _auth_set_req(u, "req_videox", now)
    elif app_key == "cy_rec":
        if _row_val(row, "p_cy_rec", 0):
            return jsonify({"ok": True})
        _auth_set_req(u, "req_cy_rec", now)
    elif app_key == "xvid":
        if _row_val(row, "xvid_enabled", 0):
            return jsonify({"ok": True})
        _auth_set_req(u, "req_xvid", now)
    else:
        return jsonify({"ok": False, "error": "Geçersiz talep."}), 400
    return jsonify({"ok": True})


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    d = request.get_json(silent=True) or {}
    ok, u = _auth_ad_gecerli(d.get("username"))   # [CASE-DUYARLI] gecersiz ( or. buyuk harf) ad = giris reddi
    pw = str(d.get("password") or "")
    if not ok or not _auth_verify(u, pw):
        return jsonify({"ok": False, "error": "Kullanıcı adı veya parola hatalı."}), 401
    tok = _auth_new_session(u, request.headers.get("User-Agent", ""))
    _auth_touch(u)
    _kilitli = _row_locked(_auth_get_user(u))
    return _auth_set_cookie(jsonify({"ok": True, "username": u, "locked": _kilitli}), u, tok)


@app.route("/api/auth/exists", methods=["GET"])
def api_auth_exists():
    ok, u = _auth_ad_gecerli(request.args.get("username"))
    var = False
    if ok:
        try:
            var = _auth_get_user(u) is not None
        except Exception:
            var = False
    rezerve = (u == GX_ADMIN_KULLANICI)
    return jsonify({"ok": True, "valid": ok, "exists": var, "reserved": rezerve})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    _auth_delete_session(_cookie_jti())
    return _auth_clear_cookie(jsonify({"ok": True}))


@app.route("/api/auth/me", methods=["GET"])
def api_auth_me():
    r = _auth_current()
    out = {"app_build": PANEL_SURUM}
    if not r:
        out["loggedIn"] = False
        return jsonify(out)
    _auth_touch(r["username"])
    out.update({
        "loggedIn": True,
        "username": r["username"],
        "isAdmin": bool(r["is_admin"]),
        "locked": _row_locked(r),
        "approved": _row_approved(r) or bool(r["is_admin"]),
        "kvkk_onay": _kvkk_tam(r),
        "perms": {"extension": bool(r["p_ext"]), "download": bool(r["p_dl"]),
                  "videox": bool(r["p_vx"]), "canliyayin": bool(_row_val(r, "p_cy", 0)) or bool(r["is_admin"]),
                  "goruntux": bool(_row_val(r, "p_gx", 1)) or bool(r["is_admin"])},
        # [ERISIM TALEBI] Bekleyen talepler (req_ epoch>0 -> true). Kilavuz "Yoneticiden iste" butonu bunu okur:
        # talep varken "iletildi", admin IPTAL/izin verince (req_ sifirlanir) -> buton tekrar aktif ("iste").
        # Boylece kullanici iptali YALNIZ Kilavuz butonundan anlar (modallar anlik/yerel kalir). Admin -> hepsi False.
        "req": ({"gx": False, "cy": False, "acct": False, "ext": False, "download": False,
                 "videox": False, "cy_rec": False, "xvid": False} if r["is_admin"] else {
                    "gx": bool(int(_row_val(r, "req_gx", 0) or 0)),
                    "cy": bool(int(_row_val(r, "req_cy", 0) or 0)),
                    "acct": bool(int(_row_val(r, "req_acct", 0) or 0)),
                    "ext": bool(int(_row_val(r, "req_ext", 0) or 0)),
                    "download": bool(int(_row_val(r, "req_download", 0) or 0)),
                    "videox": bool(int(_row_val(r, "req_videox", 0) or 0)),
                    "cy_rec": bool(int(_row_val(r, "req_cy_rec", 0) or 0)),
                    "xvid": bool(int(_row_val(r, "req_xvid", 0) or 0)),
                }),
        "sec_q": _row_val(r, "sec_q", "") or "",
        "has_sec": bool(_row_val(r, "sec_a_hash", "")),
        "xvid_enabled": bool(_row_val(r, "xvid_enabled", 0)) or bool(r["is_admin"]),
        # [KESTIRME ANAHTARI] ortak /ayarlar Kestirme sekmesi icin: sahibine kendi anahtari + cihaz listesi
        "xvid_key": _row_val(r, "xvid_key", "") or "",
        "xvid_dev_count": _xvid_device_count(r["username"]),
        "xvid_dev_limit": _xvid_limit_from_row(r),
        "xvid_devices": _xvid_device_list(r["username"]),
        "yeni_sistem": (str(_meta_get("surum_kanal", "admin")).strip().lower() == "genel") or bool(r["is_admin"]),   # [SURUM KANALI] iki-katmanli yayin: admin DAIMA; kanal 'genel' -> herkes (GX ile AYNI coz)
    })
    return jsonify(out)


@app.route("/api/auth/change-password", methods=["POST"])
def api_auth_change_password():
    r = _auth_current()
    if not r:
        return jsonify({"ok": False, "error": "Oturum bulunamadı, lütfen tekrar giriş yapın."}), 401
    d = request.get_json(silent=True) or {}
    eski = str(d.get("old_password") or "")
    yeni = str(d.get("new_password") or "")
    u = r["username"]
    if not _auth_verify(u, eski):
        return jsonify({"ok": False, "error": "Mevcut parola hatalı."}), 403
    if len(yeni) < 6:
        return jsonify({"ok": False, "error": "Yeni parola en az 6 karakter olmalı."}), 400
    if yeni == eski:
        return jsonify({"ok": False, "error": "Yeni parola eskisinden farklı olmalı."}), 400
    try:
        _auth_set_password(u, yeni)
    except Exception:
        return jsonify({"ok": False, "error": "Parola güncellenemedi, tekrar deneyin."}), 500
    _auth_touch(u)
    return jsonify({"ok": True})


@app.route("/api/auth/delete-account", methods=["POST"])
def api_auth_delete_account():
    # [HESAP SILME] Kullanici KENDI hesabini + hesapla iliskili TUM kullanici verisini KALICI siler
    # (users satiri + sessions + xvid_devices -> GX/CY dahil sunucu-tarafi her sey). Yikici + geri-alinamaz:
    # mevcut parola DOGRULANIR + "HESABIMI SİL" onay metni zorunlu. Admin MUAF (tek yoneticinin kendini
    # kilitlemesini onler; admin baska hesaplari /admin'den siler). Basari -> SSO cerezi silinir (oturum biter).
    r = _auth_current()
    if not r:
        return jsonify({"ok": False, "error": "Oturum bulunamadı, lütfen tekrar giriş yapın."}), 401
    u = r["username"]
    if bool(r["is_admin"]) or u == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Yönetici hesabı bu yolla silinemez."}), 403
    d = request.get_json(silent=True) or {}
    parola = str(d.get("password") or "")
    onay = str(d.get("confirm") or "")
    # Onay metni: Turkce i/I klavye varyantlarina toleransli (hepsi 'I'ya indirgenip buyutulur).
    def _nrm(s):
        s = (s or "").strip()
        for a in ("İ", "ı", "i"):
            s = s.replace(a, "I")
        return s.upper()
    if not _auth_verify(u, parola):
        return jsonify({"ok": False, "error": "Parola hatalı."}), 403
    if _nrm(onay) != _nrm("HESABIMI SİL"):
        return jsonify({"ok": False, "error": "Onaylamak için kutuya HESABIMI SİL yazın."}), 400
    try:
        _auth_delete_user(u, deleted_by=u)   # [KAYIT DEFTERI] kendi silmesi (deleted_by==username)
    except Exception as e:
        # [TANI] Uretim MySQL'inde sessiz basarisizligi gormek icin GERCEK hatayi hem loga hem yanita koy.
        import traceback
        try:
            print("[panel delete-account] HATA (" + str(u) + "): " + repr(e) + "\n" + traceback.format_exc(), flush=True)
        except Exception:
            pass
        return jsonify({"ok": False, "error": "Hesap silinemedi: " + str(e)}), 500
    return _auth_clear_cookie(jsonify({"ok": True}))


@app.route("/api/auth/forgot/question", methods=["POST"])
def api_auth_forgot_question():
    d = request.get_json(silent=True) or {}
    _, u = _auth_ad_gecerli(d.get("username"))
    if u == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Bu hesapta güvenlik sorusu tanımlı değil."}), 404
    q = _auth_get_security_q(u)
    if not q:
        return jsonify({"ok": False, "error": "Bu hesapta güvenlik sorusu tanımlı değil. Lütfen yönetici ile iletişime geçin."}), 404
    return jsonify({"ok": True, "question": q})


@app.route("/api/auth/forgot/reset", methods=["POST"])
def api_auth_forgot_reset():
    d = request.get_json(silent=True) or {}
    _, u = _auth_ad_gecerli(d.get("username"))
    cevap = str(d.get("answer") or "")
    yeni = str(d.get("new_password") or "")
    if u == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Bu hesap için bu yol kapalı."}), 403
    if _forgot_rate_limited(u):
        return jsonify({"ok": False, "error": "Çok fazla deneme. Lütfen biraz sonra tekrar deneyin."}), 429
    if not _auth_verify_security(u, cevap):
        _forgot_rate_register(u)
        return jsonify({"ok": False, "error": "Güvenlik cevabı hatalı."}), 403
    if len(yeni) < 6:
        return jsonify({"ok": False, "error": "Yeni parola en az 6 karakter olmalı."}), 400
    try:
        _auth_set_password(u, yeni)
        _auth_delete_all_sessions(u)
    except Exception:
        return jsonify({"ok": False, "error": "Parola sıfırlanamadı, tekrar deneyin."}), 500
    _forgot_rate_clear(u)
    return jsonify({"ok": True})


@app.route("/api/auth/security-set", methods=["POST"])
def api_auth_security_set():
    r = _auth_current()
    if not r:
        return jsonify({"ok": False, "error": "Oturum bulunamadı, lütfen tekrar giriş yapın."}), 401
    d = request.get_json(silent=True) or {}
    eski = str(d.get("old_password") or "")
    sec_q = str(d.get("sec_q") or "").strip()
    sec_a = str(d.get("sec_a") or "")
    u = r["username"]
    if not _auth_verify(u, eski):
        return jsonify({"ok": False, "error": "Mevcut parola hatalı."}), 403
    if not sec_q:
        return jsonify({"ok": False, "error": "Güvenlik sorusu gerekli."}), 400
    if len(_auth_norm_cevap(sec_a)) < 2:
        return jsonify({"ok": False, "error": "Güvenlik cevabı en az 2 karakter olmalı."}), 400
    try:
        _auth_set_security(u, sec_q, sec_a)
    except Exception:
        return jsonify({"ok": False, "error": "Güncellenemedi, tekrar deneyin."}), 500
    _auth_touch(u)
    return jsonify({"ok": True})


@app.route("/api/auth/xvid-key/rotate", methods=["POST"])
def api_auth_xvid_key_rotate():
    # [KESTIRME ANAHTARI] Oturumlu: kullanici KENDI kestirme anahtarini uretir/yeniler (eskisi aninda gecersiz).
    r = _auth_current()
    if not r:
        return jsonify({"ok": False, "error": "Oturum bulunamadı, lütfen tekrar giriş yapın."}), 401
    try:
        key = _auth_set_xvid_key(r["username"])
    except Exception:
        return jsonify({"ok": False, "error": "Anahtar üretilemedi, tekrar deneyin."}), 500
    return jsonify({"ok": True, "key": key})


@app.route("/api/auth/xvid-key/clear", methods=["POST"])
def api_auth_xvid_key_clear():
    # [KESTIRME ANAHTARI] Oturumlu: kullanici kendi kestirme anahtarini siler (kestirmesi calismaz olur).
    r = _auth_current()
    if not r:
        return jsonify({"ok": False, "error": "Oturum bulunamadı, lütfen tekrar giriş yapın."}), 401
    try:
        _auth_clear_xvid_key(r["username"])
    except Exception:
        return jsonify({"ok": False, "error": "Silinemedi, tekrar deneyin."}), 500
    return jsonify({"ok": True})


@app.route("/api/auth/xvid-device/remove", methods=["POST"])
def api_auth_xvid_device_remove():
    # [KESTIRME CIHAZ] Oturumlu: kullanici KENDI kayitli cihazlarindan birini kaldirir (o slot serbest kalir).
    r = _auth_current()
    if not r:
        return jsonify({"ok": False, "error": "Oturum bulunamadı, lütfen tekrar giriş yapın."}), 401
    d = request.get_json(silent=True) or {}
    dev = str(d.get("dev") or "")
    if not dev.strip():
        return jsonify({"ok": False, "error": "Cihaz belirtilmedi."}), 400
    _xvid_remove_device(r["username"], dev)
    return jsonify({"ok": True, "devices": _xvid_device_list(r["username"]),
                    "count": _xvid_device_count(r["username"]), "limit": _xvid_limit_from_row(r)})


# ------------------------------- ADMIN UCLARI -------------------------------
def _admin_guard():
    u = _auth_current()
    if not u or not u["is_admin"]:
        return None
    return u


def _ext_latest_version():
    """GX'in merkeze yazdigi EN GUNCEL eklenti damgasi ("surum·hash"). Admin 'guncel/eski'
    rozetini bununla belirler (kullanicinin ext_version'u == bu ise 'guncel'). GX x-word/
    dosyalarinin tek sahibi -> damgayi o yazar (app_meta). Tablo/satir yoksa veya merkezi DB
    kapaliysa bos doner; admin JS bos sonSurum'da rozeti notr birakir (yanlis 'eski' demez)."""
    try:
        with _AUTH_LOCK:
            rows = _auth_db().execute("SELECT v FROM app_meta WHERE k='ext_latest_version'").fetchall()
        return (rows[0]["v"] if rows else "") or ""
    except Exception:
        return ""


@app.route("/api/admin/users", methods=["GET"])
def api_admin_users():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    return jsonify({"ok": True, "users": _auth_list_users(), "now": time.time(),
                    "app_build": PANEL_SURUM, "ext_latest_version": _ext_latest_version()})


# ===== [HAZIR KANALLAR] Canli Yayin preset yonetimi — panel admin UI -> CY API proxy =====
# Preset mantigi (YouTube kanal cozumu + kullanici streams yayilimi) CY'ye sikica bagli; panele
# Python olarak ikizlemek riskli (semantik ayrismasi presetleri bozar). Bu yuzden panel SADECE
# ince proxy: admin'in sso_session cerezini CY'ye iletir (CY authenticate kabul eder, requireAdmin
# is_admin'i merkezi DB'den okur). Panel tarafinda da _admin_guard() ile cift korumali.
def _cy_preset_proxy(method, sub_path, body=None):
    """CY /api/preset-channels{sub_path} cagrisini admin'in sso_session cerezini ileterek yapar.
    Doner: (http_status:int, ham_govde:bytes)."""
    import urllib.request, urllib.error, urllib.parse
    url = config.CY_API_URL.rstrip("/") + "/preset-channels" + sub_path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "panel-admin")
    sso = request.cookies.get(config.SSO_COOKIE)
    if sso:
        req.add_header("Cookie", config.SSO_COOKIE + "=" + sso)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception:
        return 502, json.dumps({"error": "Canlı Yayın API'sine ulaşılamadı."}).encode("utf-8")


def _cy_preset_cevap(st, raw):
    return Response(raw, status=st, mimetype="application/json")


@app.route("/api/admin/xvid-shortcut", methods=["GET", "POST"])
def api_admin_xvid_shortcut():
    # [KESTIRME ICLOUD LINKI] Admin, iOS kestirme iCloud linkini okur/gunceller. GET -> {url, default}.
    # POST {url} -> kaydeder (bos string -> buton gizlenir; icloud.com/shortcuts/ disi link reddedilir).
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    if request.method == "GET":
        return jsonify({"ok": True,
                        "url": _config_get("xvid_shortcut_url", XVID_SHORTCUT_URL_DEFAULT) or "",
                        "default": XVID_SHORTCUT_URL_DEFAULT})
    d = request.get_json(silent=True) or {}
    url = str(d.get("url", "")).strip()
    if url and not url.startswith("https://www.icloud.com/shortcuts/"):
        return jsonify({"ok": False, "error": "Link https://www.icloud.com/shortcuts/ ile başlamalı."}), 400
    if len(url) > 2000:
        return jsonify({"ok": False, "error": "Link çok uzun."}), 400
    try:
        _config_set("xvid_shortcut_url", url)
    except Exception as e:
        print(f"[config] xvid_shortcut_url kaydedilemedi: {e}", flush=True)
        return jsonify({"ok": False, "error": "Kaydedilemedi."}), 500
    return jsonify({"ok": True, "url": url})


@app.route("/api/admin/surum-kanal", methods=["GET", "POST"])
def api_admin_surum_kanal():
    # [SURUM KANALI] Iki-katmanli yayin anahtari (app_meta.surum_kanal; GX+panel+CY /me'de coz). GET -> {ok, kanal}.
    # POST {kanal:'admin'|'genel'}. 'admin' (varsayilan) = yeni ozellikler YALNIZ admin'de (deneme). 'genel' = herkese.
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    if request.method == "GET":
        return jsonify({"ok": True, "kanal": (str(_meta_get("surum_kanal", "admin")).strip().lower() or "admin")})
    d = request.get_json(silent=True) or {}
    kanal = str(d.get("kanal", "")).strip().lower()
    if kanal not in ("admin", "genel"):
        return jsonify({"ok": False, "error": "kanal 'admin' veya 'genel' olmalı."}), 400
    try:
        _meta_set("surum_kanal", kanal)
    except Exception as e:
        print(f"[surum_kanal] kaydedilemedi: {e}", flush=True)
        return jsonify({"ok": False, "error": "Kaydedilemedi."}), 500
    return jsonify({"ok": True, "kanal": kanal})


@app.route("/api/admin/presets", methods=["GET"])
def api_admin_presets_list():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    return _cy_preset_cevap(*_cy_preset_proxy("GET", ""))


@app.route("/api/admin/presets", methods=["POST"])
def api_admin_presets_add():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    return _cy_preset_cevap(*_cy_preset_proxy("POST", "", request.get_json(silent=True) or {}))


@app.route("/api/admin/presets/reorder", methods=["POST"])
def api_admin_presets_reorder():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    return _cy_preset_cevap(*_cy_preset_proxy("POST", "/reorder", request.get_json(silent=True) or {}))


@app.route("/api/admin/presets/<slug>", methods=["PUT"])
def api_admin_presets_edit(slug):
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    import urllib.parse
    return _cy_preset_cevap(*_cy_preset_proxy("PUT", "/" + urllib.parse.quote(slug, safe=""),
                                              request.get_json(silent=True) or {}))


@app.route("/api/admin/presets/<slug>", methods=["DELETE"])
def api_admin_presets_delete(slug):
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    import urllib.parse
    return _cy_preset_cevap(*_cy_preset_proxy("DELETE", "/" + urllib.parse.quote(slug, safe="")))


@app.route("/api/admin/users/perms", methods=["POST"])
def api_admin_perms():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin izinleri değiştirilemez."}), 400
    _auth_set_perms(target, bool(d.get("extension")), bool(d.get("download")), bool(d.get("videox")))
    return jsonify({"ok": True})


@app.route("/api/admin/users/cy", methods=["POST"])
def api_admin_cy():
    # [YENI] Canli Yayin kullanma izni ac/kapat.
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin daima erişimli."}), 400
    _auth_set_cy(target, bool(d.get("enabled")))
    return jsonify({"ok": True})


@app.route("/api/admin/users/cy-rec", methods=["POST"])
def api_admin_cy_rec():
    # [CY KAYIT] Canli Yayin KAYIT izni ac/kapat (izlemeden bagimsiz). Admin daima kaydedebilir.
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin daima kaydedebilir."}), 400
    _auth_set_cy_rec(target, bool(d.get("enabled")))
    return jsonify({"ok": True})


@app.route("/api/admin/users/gx-linkrapor", methods=["POST"])
def api_admin_gx_linkrapor():
    # [GX LINK RAPORU] Profil 'sadece linkler' raporu izni ac/kapat. Admin daima muaf.
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin daima kullanabilir."}), 400
    _auth_set_gx_linkrapor(target, bool(d.get("enabled")))
    return jsonify({"ok": True})


@app.route("/api/admin/users/req-clear", methods=["POST"])
def api_admin_req_clear():
    # [ERISIM TALEBI IPTAL] Admin bekleyen bir talebi IZIN VERMEDEN iptal eder (req_ kolonunu sifirlar).
    # Kullaniciya bildirim YOK; kullanici iptali yalniz Kilavuz "Yoneticiden iste" butonunun tekrar
    # aktiflesmesinden (/api/auth/me req.* false) anlar. Yalniz gecerli req_ kolonlari kabul edilir.
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    col = str(d.get("col") or "")
    if col not in _REQ_KOLONLAR:
        return jsonify({"ok": False, "error": "Geçersiz talep kolonu."}), 400
    with _AUTH_LOCK:
        _auth_clear_req(target, col)   # caller lock tutar varsayar -> burada tutuyoruz
        try:
            _auth_db().commit()
        except Exception:
            pass
    return jsonify({"ok": True})


@app.route("/api/admin/users/gx", methods=["POST"])
def api_admin_gx():
    # [GX] GörüntüX ANA erisim izni ac/kapat. Alt-izinler (eklenti/indirme/videox/kestirme) KORUNUR;
    # GX kapaliyken pasif gorunur, tekrar acilinca eski haline doner.
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin daima erişimli."}), 400
    _auth_set_gx(target, bool(d.get("enabled")))
    return jsonify({"ok": True})


@app.route("/api/admin/users/sira", methods=["POST"])
def api_admin_sira():
    # [SIRALAMA] Admin kullanici listesini ELLE sirala. Body: {order:["user1","user2",...]}.
    # Yalniz var olan kullanicilar; tekrarsiz; verilen sira = index. Listede olmayanlar sira NULL (en altta).
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    order = d.get("order")
    if not isinstance(order, list):
        return jsonify({"ok": False, "error": "Geçersiz sıra."}), 400
    temiz, gorulen = [], set()
    for x in order:
        if not isinstance(x, str):
            continue
        u = x.strip()
        if not u or u in gorulen:
            continue
        if _auth_get_user(u):
            temiz.append(u)
            gorulen.add(u)
    _auth_set_sira(temiz)
    return jsonify({"ok": True, "count": len(temiz)})


@app.route("/api/admin/users/xvid", methods=["POST"])
def api_admin_xvid():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin kestirmesi daima açık."}), 400
    _auth_set_xvid_enabled(target, bool(d.get("enabled")))
    return jsonify({"ok": True})


@app.route("/api/admin/users/xvid-limit", methods=["POST"])
def api_admin_xvid_limit():
    # [KESTIRME CIHAZ] Admin kullanici basina cihaz limitini (users.xvid_dev_limit) ayarlar (1..99).
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    try:
        istenen = int(d.get("limit"))
    except Exception:
        return jsonify({"ok": False, "error": "Geçersiz limit."}), 400
    lim = _auth_set_xvid_limit(target, istenen)
    return jsonify({"ok": True, "limit": lim})


@app.route("/api/admin/users/xvid-reset", methods=["POST"])
def api_admin_xvid_reset():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    _xvid_reset_devices(target)
    return jsonify({"ok": True})


@app.route("/api/admin/users/lock", methods=["POST"])
def api_admin_lock():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin kilitlenemez."}), 400
    _auth_set_locked(target, bool(d.get("locked")))
    return jsonify({"ok": True})


@app.route("/api/admin/users/approve", methods=["POST"])
def api_admin_approve():
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if not _auth_get_user(target):
        return jsonify({"ok": False, "error": "Kullanıcı yok."}), 404
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin daima onaylı."}), 400
    _auth_set_approved(target, bool(d.get("approved")))
    return jsonify({"ok": True})


@app.route("/api/admin/users/create", methods=["POST"])
def api_admin_create():
    # [YENI] Admin dogrudan kullanici ekler (onayli, istege gore izinlerle). Canli Yayin "admin ekler" modeline uyar.
    if not _admin_guard():
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    ok, u = _auth_ad_gecerli(d.get("username"))
    pw = str(d.get("password") or "")
    if not ok:
        return jsonify({"ok": False, "error": "Kullanıcı adı 3-32 karakter ve yalnız küçük harf olmalı (a-z, rakam, . _ -)."}), 400
    if len(pw) < 6:
        return jsonify({"ok": False, "error": "Parola en az 6 karakter olmalı."}), 400
    if u == GX_ADMIN_KULLANICI or _auth_get_user(u):
        return jsonify({"ok": False, "error": "Bu kullanıcı adı alınmış."}), 409
    try:
        _auth_create_user(u, pw, is_admin=False,
                          perms=(1 if d.get("extension") else 0, 1 if d.get("download") else 0, 1 if d.get("videox") else 0),
                          approved=True, canliyayin=bool(d.get("canliyayin")))
    except Exception:
        return jsonify({"ok": False, "error": "Oluşturulamadı."}), 500
    return jsonify({"ok": True})


@app.route("/api/admin/users/delete", methods=["POST"])
def api_admin_delete():
    admin_u = _admin_guard()
    if not admin_u:
        return jsonify({"ok": False}), 403
    d = request.get_json(silent=True) or {}
    _, target = _auth_ad_gecerli(d.get("username"))
    if target == GX_ADMIN_KULLANICI:
        return jsonify({"ok": False, "error": "Admin silinemez."}), 400
    try:
        _auth_delete_user(target, deleted_by=admin_u["username"])   # [KAYIT DEFTERI] silen admin
    except Exception as e:
        import traceback
        try:
            print("[panel admin-delete] HATA (" + str(target) + "): " + repr(e) + "\n" + traceback.format_exc(), flush=True)
        except Exception:
            pass
        return jsonify({"ok": False, "error": "Silinemedi: " + str(e)}), 500
    return jsonify({"ok": True})


if __name__ == "__main__":
    port = int(os.environ.get("PANEL_PORT", "3021"))
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
