#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Faz 5a sonrası Kestirme (xvid) BACKFILL — anahtar + cihaz kayıtları.

Migrasyon iki şeyi merkezî cctv_db'ye TAŞIMADI:
  1) xvid_key: panel∩gx kullanıcılarında PANEL kazandığı için, panelde boş olan ama GX'te dolu
     olanların anahtarı taşınmadı (tespit: rgurler).
  2) xvid_devices: tablo BOŞ oluşturuldu, GX'teki cihaz kayıtları kopyalanmadı → panel/admin
     herkese "0/3" gösteriyor.
Bu script goruntux.db'den okuyup ikisini de merkezî DB'ye doldurur.

GÜVENLİK: SADECE eksikleri ekler. Merkezdeki DOLU xvid_key'e ASLA dokunmaz; var olan cihaz
kaydının üzerine YAZMAZ (INSERT IGNORE); hiçbir şeyi silmez. İki kez çalışsa zararsız (idempotent).
Anahtar DEĞERLERİ ekrana yazılmaz. Dry-run VARSAYILAN — --apply olmadan MySQL'e hiç yazmaz.

Kullanım (sunucuda, migrasyonu çalıştırdığın aynı python ortamında):
  docker cp goruntux_sunucu:/data/goruntux.db /tmp/gx.db
  read -rs -p "MySQL root parolasi: " MYSQL_PASSWORD; export MYSQL_PASSWORD; echo
  python3 backfill_xvid.py --gx-db /tmp/gx.db --mysql-host 127.0.0.1 --mysql-user root            # dry-run
  python3 backfill_xvid.py --gx-db /tmp/gx.db --mysql-host 127.0.0.1 --mysql-user root --apply     # uygula
  unset MYSQL_PASSWORD; rm -f /tmp/gx.db
"""
import argparse
import os
import sqlite3
import sys


def read_gx_keys(path):
    """goruntux.db -> {username: xvid_key} (yalnız DOLU anahtarlar). Bayat semayi tolere eder."""
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute("SELECT * FROM users").fetchall()
    finally:
        con.close()
    out = {}
    for r in rows:
        keys = set(r.keys())
        if "xvid_key" not in keys or "username" not in keys:
            continue
        u, k = r["username"], r["xvid_key"]
        if u and k:
            out[u] = k
    return out


def read_gx_devices(path):
    """goruntux.db -> [{username,dev,first_seen,last_seen,cnt}]. Tablo/kolon yoksa bos doner."""
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    try:
        try:
            rows = con.execute("SELECT * FROM xvid_devices").fetchall()
        except sqlite3.OperationalError:
            return []   # tablo yok (bayat sema)
    finally:
        con.close()
    out = []
    for r in rows:
        keys = set(r.keys())
        if "username" not in keys or "dev" not in keys:
            continue
        if not r["username"] or not r["dev"]:
            continue
        out.append({
            "username": r["username"],
            "dev": r["dev"],
            "first_seen": r["first_seen"] if "first_seen" in keys else None,
            "last_seen": r["last_seen"] if "last_seen" in keys else None,
            "cnt": r["cnt"] if "cnt" in keys else 0,
        })
    return out


def mysql_connect(args):
    import pymysql  # yalnız gerektiğinde
    pw = args.mysql_password if args.mysql_password is not None else os.environ.get("MYSQL_PASSWORD", "")
    kw = dict(
        host=args.mysql_host, port=args.mysql_port, user=args.mysql_user,
        password=pw, database=args.mysql_db, charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor, autocommit=False,
    )
    try:
        return pymysql.connect(**kw)
    except Exception:
        # MySQL 8 caching_sha2_password + TLS'siz baglanti parolayi RSA ile sifreler; bazi sistem
        # pymysql/cryptography surumlerinde "Encryption/decryption failed" patlar. TLS ile
        # (dogrulamasiz) baglaninca parola sifreli kanaldan duz gider, RSA gerekmez.
        import ssl as _ssl
        ctx = _ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
        return pymysql.connect(ssl=ctx, **kw)   # bu da patlarsa gercek hata (or. yanlis parola) yukselir


def main():
    ap = argparse.ArgumentParser(description="Kestirme xvid backfill (anahtar+cihaz; dry-run varsayilan)")
    ap.add_argument("--gx-db", required=True, help="GoruntuX SQLite yolu (goruntux.db)")
    ap.add_argument("--mysql-host", required=True)
    ap.add_argument("--mysql-port", type=int, default=3306)
    ap.add_argument("--mysql-user", required=True)
    ap.add_argument("--mysql-password", help="verilmezse MYSQL_PASSWORD ortam degiskeni")
    ap.add_argument("--mysql-db", default="cctv_db")
    ap.add_argument("--apply", action="store_true", help="GERCEKTEN yaz (yoksa dry-run)")
    args = ap.parse_args()

    if not os.path.exists(args.gx_db):
        print("HATA: goruntux.db bulunamadi: %s" % args.gx_db, file=sys.stderr)
        sys.exit(1)

    gx_keys = read_gx_keys(args.gx_db)
    gx_devs = read_gx_devices(args.gx_db)
    print("GörüntüX: dolu xvid_key=%d kullanici, xvid_devices=%d kayit" % (len(gx_keys), len(gx_devs)))

    conn = mysql_connect(args)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT username, xvid_key FROM users")
            central_keys = {r["username"]: (r["xvid_key"] or "") for r in cur.fetchall()}
            cur.execute("SELECT username, dev FROM xvid_devices")
            central_devs = {(r["username"], r["dev"]) for r in cur.fetchall()}

        # 1) Anahtar: merkezde BOŞ, GX'te DOLU
        key_plan = [u for u, k in gx_keys.items() if u in central_keys and not central_keys[u]]
        key_eksik_satir = [u for u in gx_keys if u not in central_keys]
        # 2) Cihaz: GX'te var, merkezde (username,dev) YOK
        dev_plan = [d for d in gx_devs if (d["username"], d["dev"]) not in central_devs]

        print("-" * 60)
        if key_eksik_satir:
            print("UYARI: GX'te anahtar var ama merkezde kullanici satiri YOK (atlanir): %s"
                  % ", ".join(key_eksik_satir))
        print("ANAHTAR doldurulacak (merkezde bos, GX dolu): %d kullanici %s"
              % (len(key_plan), key_plan if key_plan else ""))
        # cihaz planini kullaniciya gore ozetle
        dev_by_user = {}
        for d in dev_plan:
            dev_by_user[d["username"]] = dev_by_user.get(d["username"], 0) + 1
        print("CIHAZ eklenecek (merkezde olmayan): %d kayit %s"
              % (len(dev_plan), dict(dev_by_user) if dev_by_user else ""))
        print("-" * 60)

        if not key_plan and not dev_plan:
            print("Yapilacak is YOK — merkez zaten GX ile ayni. Islem gereksiz.")
            return

        if not args.apply:
            print("DRY-RUN. Yazmak icin --apply ekleyin.")
            return

        n_key = n_dev = 0
        with conn.cursor() as cur:
            for u in key_plan:
                cur.execute(
                    "UPDATE users SET xvid_key=%s WHERE username=%s AND (xvid_key IS NULL OR xvid_key='')",
                    (gx_keys[u], u))
                n_key += cur.rowcount
            for d in dev_plan:
                cur.execute(
                    "INSERT IGNORE INTO xvid_devices (username, dev, first_seen, last_seen, cnt) "
                    "VALUES (%s,%s,%s,%s,%s)",
                    (d["username"], d["dev"], d["first_seen"], d["last_seen"], d["cnt"] or 0))
                n_dev += cur.rowcount
        conn.commit()
        print(">>> BITTI: anahtar dolduruldu=%d, cihaz eklendi=%d" % (n_key, n_dev))
    finally:
        conn.close()


if __name__ == "__main__":
    main()
