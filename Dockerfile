FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir Flask gunicorn PyJWT PyMySQL bcrypt

COPY app.py /app/app.py
COPY config.py /app/config.py
COPY assets /app/assets

EXPOSE 3021

# [AUTH] Merkezi kullanici/oturum SQLite DB'si varsayilan dizini. docker-compose'da panel_data
# volume'u buraya baglanir (kalici). config.py PANEL_DATA_DIR env'ini okur; env yoksa yerelde ./_data (dev).
ENV PANEL_DATA_DIR=/data

# Uretim: gunicorn. Durum SQLite'ta (paylasimli bellek yok) ama forgot-rate-limit sozlugu bellek-ici;
# -w 1 ile tutarli (dusuk trafikli auth servisi), eszamanlilik --threads ile.
CMD ["gunicorn", "-w", "1", "--threads", "8", "-k", "gthread", "--timeout", "120", "--graceful-timeout", "30", "-b", "0.0.0.0:3021", "app:app"]
