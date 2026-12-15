#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Faz 5a — MERKEZI DB migrasyonu (panel.db + goruntux.db  ->  MySQL cctv_db.users)

NE YAPAR
  1. panel SQLite ve GoruntuX SQLite `users` tablolarini okur.
  2. Ikisini username ile birlestirir ("kimlik kumesi"): PANEL birincil otorite
     (SSO imzalayan + p_cy sahibi), GX ikincil. Farklar RAPORLANIR.
  3. Bu kimlik kumesini MySQL'deki CY `users` tablosuyla (username ile) karsilastirir:
       - yalniz-CY   : satir KALIR (ALTER varsayilanlari: approved=1, izinler=0).
       - yalniz-kimlik: MySQL'e yeni satir EKLE (streams='[]').
       - ortak        : MySQL satirinin KIMLIK+IZIN kolonlarini guncelle, CY streams/id KORU.
  4. Cakismalari (sifre hash farkli, is_admin farkli, izin farkli) ayrica listeler.

GUVENLIK
  - VARSAYILAN = DRY-RUN: hicbir sey YAZILMAZ. Plan + cakisma raporu basilir (+ JSON).
  - --apply VERILMEDIKCE MySQL'e dokunmaz. --apply once ensure_schema (idempotent ALTER),
    sonra tek transaction icinde INSERT/UPDATE.
  - MySQL baglanti bilgisi verilmezse CY tarafi okunamaz -> her kayit "INSERT (CY kontrol
    edilmedi)" olarak planlanir; GERCEK dry-run icin MySQL bilgisi ver (salt-okunur).
  - Sifre/cevap hash'leri OLDUGU GIBI tasinir (werkzeug + bcrypt KARISIK kalir); panel
    dogrulayici Faz 5b'de her iki semayi da desteklemeli. Bu script hash URETMEZ/CEVIRMEZ.

CALISTIRMA (sunucuda — SQLite volume'lerini disari al veya mount et):
  # Tam dry-run (MySQL salt-okunur):
  python3 migrate_to_central.py --panel-db panel.db --gx-db goruntux.db \
      --mysql-host 127.0.0.1 --mysql-user root --mysql-db cctv_db --out plan.json
  # Inceledikten sonra uygula:
  python3 migrate_to_central.py ... --apply
"""
import argparse
import json
import os
import sqlite3
import sys

# panel/GX SQLite 'users' kolonlari -> merkezi (MySQL) kolon adlari.
# (CAKISAN kavramlar tek kolona iner: pass_hash->password_hash, sec_q->security_question,
#  sec_a_hash->security_answer_hash.)
IDENTITY_COLS = [
    # (sqlite_kaynak, merkezi_kolon, varsayilan)
    ("pass_hash",    "password_hash",        ""),
    ("is_admin",     "is_admin",             0),
    ("p_ext",        "p_ext",                0),
    ("p_dl",         "p_dl",                 0),
    ("p_vx",         "p_vx",                 0),
    ("p_cy",         "p_cy",                 0),
    ("locked",       "locked",               0),
    ("approved",     "approved",             1),
    ("ext_version",  "ext_version",          None),
    ("ext_seen",     "ext_seen",             None),
    ("sec_q",        "security_question",    ""),
    ("sec_a_hash",   "security_answer_hash", ""),
    ("xvid_key",     "xvid_key",             None),
    ("xvid_enabled", "xvid_enabled",         0),
    ("created",      "created",              None),
    ("last_seen",    "last_seen",            None),
]
# Ortakta (panel∩CY / GX∩CY) MySQL satirinda GUNCELLENECEK kolonlar (streams + id KORUNUR):
UPDATE_COLS = [c[1] for c in IDENTITY_COLS]


def hash_scheme(h):
    if not h:
        return "empty"
    if h.startswith("pbkdf2:") or h.startswith("scrypt:"):
        return "werkzeug"
    if h.startswith("$2a$") or h.startswith("$2b$") or h.startswith("$2y$"):
        return "bcrypt"
    return "other"


def read_sqlite_users(path, has_p_cy):
    """SQLite users -> {username: {merkezi_kolon: deger}}. Bayat semalari tolere eder."""
    if not path:
        return {}
    if not os.path.exists(path):
        print("UYARI: SQLite bulunamadi, atlaniyor: %s" % path, file=sys.stderr)
        return {}
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute("SELECT * FROM users").fetchall()
    except sqlite3.OperationalError as e:
        print("UYARI: %s icinde users okunamadi: %s" % (path, e), file=sys.stderr)
        con.close()
        return {}
    out = {}
    for r in rows:
        keys = set(r.keys())
        uname = r["username"]
        if not uname:
            continue
        rec = {}
        for src, dst, default in IDENTITY_COLS:
            if src == "p_cy" and not has_p_cy:
                rec[dst] = 0
                continue
            rec[dst] = r[src] if src in keys and r[src] is not None else default
        out[uname] = rec
    con.close()
    return out


def build_identity_set(panel, gx):
    """panel (birincil) + gx (ikincil) -> kimlik kumesi + cakisma listesi."""
    conflicts = []
    ident = {}
    for u, rec in panel.items():
        ident[u] = dict(rec)
        ident[u]["_src"] = "panel"
    for u, grec in gx.items():
        if u not in ident:
            ident[u] = dict(grec)
            ident[u]["_src"] = "gx"
            continue
        # panel∩gx: panel kazanir, farklari raporla
        prec = ident[u]
        diffs = {}
        for _, dst, _ in IDENTITY_COLS:
            pv, gv = prec.get(dst), grec.get(dst)
            if dst == "password_hash":
                if hash_scheme(pv) != hash_scheme(gv) or (pv or "") != (gv or ""):
                    diffs["password_hash"] = {"panel": hash_scheme(pv), "gx": hash_scheme(gv)}
            elif (pv or 0) != (gv or 0) and dst in ("is_admin", "p_ext", "p_dl", "p_vx", "locked", "approved", "xvid_enabled"):
                diffs[dst] = {"panel": pv, "gx": gv}
        if diffs:
            conflicts.append({"user": u, "where": "panel∩gx (panel kazanir)", "diffs": diffs})
        prec["_src"] = "panel+gx"
    return ident, conflicts


def plan_against_cy(ident, cy_users, cy_checked):
    """Kimlik kumesi + CY MySQL kullanicilari -> (inserts, updates, keeps, conflicts)."""
    inserts, updates, keeps, conflicts = [], [], [], []
    cy_names = set(cy_users.keys())
    for u, rec in ident.items():
        if not cy_checked:
            inserts.append((u, rec, "CY kontrol edilmedi (MySQL yok)"))
            continue
        if u in cy_names:
            cy = cy_users[u]
            d = {}
            ch = hash_scheme(rec.get("password_hash"))
            cyh = hash_scheme(cy.get("password_hash"))
            if (rec.get("password_hash") or "") != (cy.get("password_hash") or ""):
                d["password_hash"] = {"kimlik": ch, "cy": cyh}
            if int(rec.get("is_admin") or 0) != int(cy.get("is_admin") or 0):
                d["is_admin"] = {"kimlik": rec.get("is_admin"), "cy": cy.get("is_admin")}
            if d:
                conflicts.append({"user": u, "where": "kimlik∩CY (kimlik kazanir, streams KORUNUR)", "diffs": d})
            updates.append((u, rec, cy))
        else:
            inserts.append((u, rec, "yalniz-kimlik -> yeni CY satiri"))
    # yalniz-CY kullanicilari (kimlik kumesinde yok): dokunulmaz, sadece raporla
    for u in cy_names - set(ident.keys()):
        keeps.append((u, cy_users[u]))
    return inserts, updates, keeps, conflicts


# ----------------------------- MySQL tarafi (opsiyonel) -----------------------------
def mysql_connect(args):
    import pymysql  # lazim olunca import (offline dry-run icin gerekmez)
    pw = args.mysql_password if args.mysql_password is not None else os.environ.get("MYSQL_PASSWORD", "")
    return pymysql.connect(
        host=args.mysql_host, port=args.mysql_port, user=args.mysql_user,
        password=pw, database=args.mysql_db, charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor, autocommit=False,
    )


def read_cy_users(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM users")
        rows = cur.fetchall()
    return {r["username"]: r for r in rows if r.get("username")}


def ensure_schema(conn):
    """Idempotent: eksik kolonlari ekler (ER_DUP_FIELDNAME yutulur), xvid_devices olusturur."""
    import pymysql
    adds = [
        "ADD COLUMN p_ext TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN p_dl TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN p_vx TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN p_cy TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN locked TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN approved TINYINT(1) NOT NULL DEFAULT 1",
        "ADD COLUMN ext_version VARCHAR(255) NULL",
        "ADD COLUMN ext_seen DOUBLE NULL",
        "ADD COLUMN xvid_key VARCHAR(255) NULL",
        "ADD COLUMN xvid_enabled TINYINT(1) NOT NULL DEFAULT 0",
        "ADD COLUMN created DOUBLE NULL",
        "ADD COLUMN last_seen DOUBLE NULL",
    ]
    with conn.cursor() as cur:
        for a in adds:
            try:
                cur.execute("ALTER TABLE users " + a)
            except pymysql.err.OperationalError as e:
                if e.args and e.args[0] == 1060:  # ER_DUP_FIELDNAME
                    pass
                else:
                    raise
        try:
            cur.execute("CREATE INDEX idx_users_xvid_key ON users (xvid_key)")
        except pymysql.err.OperationalError as e:
            if not (e.args and e.args[0] == 1061):  # ER_DUP_KEYNAME
                raise
        cur.execute("""CREATE TABLE IF NOT EXISTS xvid_devices (
            username VARCHAR(255) NOT NULL, dev VARCHAR(255) NOT NULL,
            first_seen DOUBLE, last_seen DOUBLE, cnt INT NOT NULL DEFAULT 0,
            PRIMARY KEY (username, dev))""")
    conn.commit()


def apply_plan(conn, inserts, updates):
    ins_cols = ["username", "streams"] + UPDATE_COLS
    ins_sql = "INSERT INTO users (%s) VALUES (%s)" % (
        ",".join(ins_cols), ",".join(["%s"] * len(ins_cols)))
    upd_sql = "UPDATE users SET %s WHERE username=%%s" % ",".join("%s=%%s" % c for c in UPDATE_COLS)
    n_ins = n_upd = 0
    with conn.cursor() as cur:
        for u, rec, _why in inserts:
            vals = [u, "[]"] + [rec.get(c) for c in UPDATE_COLS]
            cur.execute(ins_sql, vals)
            n_ins += 1
        for u, rec, _cy in updates:
            vals = [rec.get(c) for c in UPDATE_COLS] + [u]
            cur.execute(upd_sql, vals)
            n_upd += 1
    conn.commit()
    return n_ins, n_upd


# ----------------------------- rapor -----------------------------
def print_report(ident, panel, gx, cy_checked, cy_users, inserts, updates, keeps, conflicts, ident_conflicts):
    def scheme_counts(users):
        c = {}
        for r in users.values():
            s = hash_scheme(r.get("password_hash"))
            c[s] = c.get(s, 0) + 1
        return c
    print("=" * 70)
    print("FAZ 5a MIGRASYON PLANI  (DRY-RUN)" if True else "")
    print("=" * 70)
    print("Kaynak kullanici sayisi:  panel=%d  gx=%d  -> kimlik kumesi=%d"
          % (len(panel), len(gx), len(ident)))
    print("Sifre hash semalari (kimlik kumesi): %s" % scheme_counts(ident))
    if cy_checked:
        print("MySQL CY kullanicilari: %d  (hash: %s)" % (len(cy_users), scheme_counts(cy_users)))
    else:
        print("MySQL BAGLANTISI YOK -> CY tarafi kontrol edilmedi (hepsi INSERT varsayildi).")
    print("-" * 70)
    print("PLAN:  INSERT=%d   UPDATE=%d   KEEP(yalniz-CY)=%d" % (len(inserts), len(updates), len(keeps)))
    print("-" * 70)
    if inserts:
        print("EKLENECEK (yeni merkezi satir):")
        for u, rec, why in inserts:
            print("  + %-20s admin=%s izinler[ext=%s dl=%s vx=%s cy=%s] hash=%s  (%s)"
                  % (u, rec.get("is_admin"), rec.get("p_ext"), rec.get("p_dl"), rec.get("p_vx"),
                     rec.get("p_cy"), hash_scheme(rec.get("password_hash")), why))
    if updates:
        print("GUNCELLENECEK (ortak; CY streams/id korunur):")
        for u, rec, cy in updates:
            print("  ~ %-20s admin=%s->%s  hash: cy=%s -> kimlik=%s"
                  % (u, cy.get("is_admin"), rec.get("is_admin"),
                     hash_scheme(cy.get("password_hash")), hash_scheme(rec.get("password_hash"))))
    if keeps:
        print("DOKUNULMAYACAK (yalniz-CY; ALTER varsayilani approved=1, izin=0):")
        for u, cy in keeps:
            print("  = %-20s admin=%s streams=%s" % (u, cy.get("is_admin"),
                  "var" if (cy.get("streams") or "") not in ("", "[]", None) else "yok"))
    allc = ident_conflicts + conflicts
    print("-" * 70)
    if allc:
        print("!! CAKISMALAR (%d) — UYGULAMADAN ONCE INCELE:" % len(allc))
        for c in allc:
            print("  [%s] %s: %s" % (c["where"], c["user"], json.dumps(c["diffs"], ensure_ascii=False)))
    else:
        print("Cakisma yok.")
    print("=" * 70)


def main():
    ap = argparse.ArgumentParser(description="Faz 5a merkezi DB migrasyonu (dry-run varsayilan)")
    ap.add_argument("--panel-db", help="panel SQLite yolu (panel.db)")
    ap.add_argument("--gx-db", help="GoruntuX SQLite yolu (goruntux.db)")
    ap.add_argument("--mysql-host"); ap.add_argument("--mysql-port", type=int, default=3306)
    ap.add_argument("--mysql-user"); ap.add_argument("--mysql-password")
    ap.add_argument("--mysql-db", default="cctv_db")
    ap.add_argument("--apply", action="store_true", help="GERCEKTEN yaz (yoksa dry-run)")
    ap.add_argument("--out", help="plani JSON olarak buraya yaz")
    args = ap.parse_args()

    panel = read_sqlite_users(args.panel_db, has_p_cy=True)
    gx = read_sqlite_users(args.gx_db, has_p_cy=False)
    ident, ident_conflicts = build_identity_set(panel, gx)

    cy_checked = bool(args.mysql_host and args.mysql_user is not None)
    conn = cy_users = None
    if cy_checked:
        conn = mysql_connect(args)
        cy_users = read_cy_users(conn)
    else:
        cy_users = {}

    inserts, updates, keeps, conflicts = plan_against_cy(ident, cy_users, cy_checked)
    print_report(ident, panel, gx, cy_checked, cy_users, inserts, updates, keeps, conflicts, ident_conflicts)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump({
                "counts": {"panel": len(panel), "gx": len(gx), "ident": len(ident),
                           "cy": len(cy_users), "insert": len(inserts),
                           "update": len(updates), "keep": len(keeps)},
                "inserts": [{"user": u, "why": w, "rec": {k: rec.get(k) for k in UPDATE_COLS}} for u, rec, w in inserts],
                "updates": [{"user": u} for u, _, _ in updates],
                "keeps": [u for u, _ in keeps],
                "conflicts": ident_conflicts + conflicts,
            }, f, ensure_ascii=False, indent=2)
        print("JSON plan yazildi: %s" % args.out)

    if args.apply:
        if not cy_checked:
            print("HATA: --apply icin MySQL baglanti bilgisi SART.", file=sys.stderr)
            sys.exit(2)
        print("\n>>> --apply: ensure_schema + INSERT/UPDATE uygulaniyor...")
        ensure_schema(conn)
        n_ins, n_upd = apply_plan(conn, inserts, updates)
        print(">>> BITTI: INSERT=%d  UPDATE=%d" % (n_ins, n_upd))
    if conn:
        conn.close()


if __name__ == "__main__":
    main()
