# -*- coding: utf-8 -*-
# [PANEL] Merkezi SSO portali yapilandirmasi. Tum sabitler + .env yukleyici burada.
# Mimari karar: panel = kimlik otoritesi. Giris basarili olunca ".rgmedya.tr" alanina
# imzali JWT cerezi (SSO_COOKIE) yazilir -> goruntux + canli-yayin bu cerezi dogrular,
# kendi login'ini KULLANMAZ. Kullanici deposu MERKEZI (bu SQLite), GoruntuX auth'u baz alir.
import os


def _load_env():
    # app.py'yi DOGRUDAN calistirinca (python app.py) da .env okunsun. Docker'da env_file ayni isi yapar.
    # Yalniz TANIMSIZ anahtarlari set eder -> mevcut ortam/docker KAZANIR.
    try:
        yol = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        if not os.path.exists(yol):
            return
        with open(yol, "r", encoding="utf-8") as f:
            for satir in f:
                satir = satir.strip()
                if not satir or satir.startswith("#") or "=" not in satir:
                    continue
                k, v = satir.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
    except Exception:
        pass


_load_env()


def _env(k, d=""):
    v = os.environ.get(k)
    return v if v is not None else d


# ---- Veri dizini: merkezi kullanici/oturum SQLite DB'si (docker'da /data volume) ----
DATA_DIR = _env("PANEL_DATA_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "_data")
DB_YOL = os.path.join(DATA_DIR, "panel.db")

# ---- [FAZ 5b] MERKEZI DB (MySQL xserver/cctv_db = Canli Yayin'in DB'si) ----
# Bayrak KAPALIYKEN (varsayilan "0") yukaridaki SQLite kullanilir -> SIFIR regresyon.
# ACIK ("1") iken auth cekirdegi MySQL uzerinde calisir (app.py _mysql_baglan + sim katmani).
# Uretimde panel konteyneri xserver'a ayni docker agindan (external network) veya host 127.0.0.1:3306
# ile erisir. Sifre .env'den (PANEL_MYSQL_PASSWORD) — ASLA commit edilmez.
MERKEZI_DB = (_env("PANEL_MERKEZI_DB", "0") == "1")
MYSQL_HOST = _env("PANEL_MYSQL_HOST", "xserver")
MYSQL_PORT = int(_env("PANEL_MYSQL_PORT", "3306"))
MYSQL_USER = _env("PANEL_MYSQL_USER", "root")
MYSQL_PASSWORD = _env("PANEL_MYSQL_PASSWORD", "")
MYSQL_DB = _env("PANEL_MYSQL_DB", "cctv_db")

# ---- Tek admin (rezerve kullanici adi) — her iki uygulamanin da yoneticisi ----
ADMIN_KULLANICI = "rgurler"

# ---- Giris kapisi: 0 -> kapali (yerel hata ayiklama). Varsayilan 1 (zorunlu). ----
AUTH_ZORUNLU = (_env("GX_AUTH_ZORUNLU", "1") != "0")

# ---- SSO cerezi: ".rgmedya.tr" alanina kapsamli JWT. panel + goruntux + canli-yayin AYNI ----
# SSO_SECRET uretimde ZORUNLU ve her uc serviste AYNI olmali. Bos ise app.py dev-fallback uretir + uyarir
# (uretimde asla bos birakma; aksi halde her restart'ta herkesin oturumu duser).
SSO_SECRET = _env("SSO_SECRET", "")
SSO_COOKIE = _env("SSO_COOKIE", "sso_session")   # tum alt alanlarin okudugu cerez adi
SSO_DOMAIN = _env("SSO_DOMAIN", "")         # uretim: ".rgmedya.tr" ; yerel: bos (localhost)
SSO_MAXAGE = int(_env("SSO_MAXAGE", str(30 * 24 * 3600)))   # cerez/JWT omru (sn)
JWT_ALG = "HS256"

# ---- Canli Yayin backend API (Hazir Kanallar yonetimi panel admin'den CY'ye PROXY'lenir) ----
# Panel preset yonetim UI'si bu adrese sunucu-tarafli istek atar; admin'in sso_session cerezi
# iletilir (CY authenticate SSO_KABUL ile kabul eder, requireAdmin is_admin'i merkezi DB'den okur).
# Karmasik mantik (YouTube kanal cozumu + kullanici streams yayilimi) CY'de TEK yerde kalir.
CY_API_URL = _env("PANEL_CY_API_URL", _env("URL_CANLIYAYIN", "https://canliyayin.rgmedya.tr").rstrip("/") + "/api")

# ---- Portal kartlari: giris sonrasi listelenen uygulamalar ----
# gate (ERISIM YOKSA KART TAMAMEN GIZLENIR, rozet YOK): "all" (tum onayli) |
#   "perm:<kolon>" (o izin kolonu 1 ise) | "anyperm:<k1,k2,..>" (kolonlardan en az biri 1 ise) |
#   "admin" (yalniz rgurler). Admin her zaman tum kartlari gorur.
UYGULAMALAR = [
    {"ad": "GörüntüX", "url": _env("URL_GORUNTUX", "https://goruntux.rgmedya.tr"),
     "gate": "anyperm:p_ext,p_dl,p_vx,xvid_enabled", "aciklama": "Sosyal medya rapor paneli",
     "logo": "/logos/goruntux.png"},
    {"ad": "Canlı Yayın", "url": _env("URL_CANLIYAYIN", "https://canliyayin.rgmedya.tr"),
     "gate": "perm:p_cy", "aciklama": "Canlı yayın takip paneli",
     "logo": "/logos/canliyayin.svg"},
    {"ad": "Hesabını Bil", "url": _env("URL_HESABINIBIL", "https://hesabinibil.rgmedya.tr"),
     "gate": "admin", "aciklama": "Yönetici aracı",
     "logo": "/logos/hesabinibil.svg"},
]

# [TEK UYGULAMA OTO-YÖNLENDİR] Admin olmayan kullanıcının TAM 1 erişilebilir uygulaması
# varsa portal '/' onu göstermeden doğrudan o uygulamaya 302 yönlendirir. False -> portal
# her zaman gösterilir (eski davranış). Hesap kilitli ise gate zaten locked.html gösterir.
TEK_PANEL_OTOYON = _env("TEK_PANEL_OTOYON", "1") not in ("0", "false", "False", "")
