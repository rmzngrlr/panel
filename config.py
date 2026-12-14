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

# ---- Portal kartlari: giris sonrasi listelenen uygulamalar ----
# gate: "all" (tum onayli kullanicilar) | "perm:<kolon>" (o izin kolonu 1 ise) | "admin" (yalniz rgurler)
UYGULAMALAR = [
    {"ad": "GörüntüX", "url": _env("URL_GORUNTUX", "https://goruntux.rgmedya.tr"),
     "gate": "all", "aciklama": "Sosyal medya rapor paneli"},
    {"ad": "Canlı Yayın", "url": _env("URL_CANLIYAYIN", "https://canliyayin.rgmedya.tr"),
     "gate": "perm:p_cy", "aciklama": "Canlı yayın takip paneli"},
    {"ad": "Hesabını Bil", "url": _env("URL_HESABINIBIL", "https://hesabinibil.rgmedya.tr"),
     "gate": "admin", "aciklama": "Yönetici aracı"},
]
