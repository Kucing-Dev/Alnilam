# ✦ Alnilam: SSRF Reverse Proxy WAF (C3)

Berdiri di depan aplikasi, memeriksa request masuk, dan memblokir URL berbahaya.
Diuji dengan c3c 0.8.7 di Linux x86_64.

## Build, uji, jalankan
    c3c build
    python3 tests/run.py
    ./build/alnilam --listen 127.0.0.1:8080 --upstream 127.0.0.1:3000
    ./build/alnilam --check "http://0x7f000001/"
    ./build/alnilam --upstream 127.0.0.1:3000 --monitor --allow api.partner.com

## Upstream asli (v1.1)
Butuh OpenSSL: `apt install libssl-dev`
    ./build/alnilam --upstream https://domainmu.com
Header Host disesuaikan otomatis (matikan dengan --preserve-host) dan redirect ke
upstream dijadikan relatif. Pakai hanya untuk situs milikmu atau yang memberi izin.

## v1.2
    ./build/alnilam --egress --listen 127.0.0.1:8888 --log-json egress.jsonl
    HTTP_PROXY=http://127.0.0.1:8888 HTTPS_PROXY=http://127.0.0.1:8888 <perintah aplikasimu>
    ./build/alnilam --upstream https://domainmu.com --rate 120 --max-conn 64 --log-json waf.jsonl
    python3 tests/fuzz.py

Egress Guard hanya efektif jika aplikasi memakai proxy tersebut. Paksa dengan firewall
(tolak koneksi keluar langsung) agar tidak bisa dilewati. Proses root diturunkan ke nobody.
Belum ada: kebijakan per route, TLS masuk, multipart/XML/chunked, seccomp, reload konfigurasi.

## Yang diperiksa
Path, query, body form dan JSON, serta header X-*. IP internal, link-local/metadata,
penulisan IP yang disamarkan, userinfo, skema selain http/https, dan double encoding diblokir.
Body dengan format lain, chunked, atau terkompresi ditolak (fail-closed).

## Keterbatasan (wajib dibaca)
- DNS rebinding dan redirect TIDAK bisa dicegah di WAF inbound, karena aplikasi
  me-resolve ulang sendiri. Tetap pasang filter egress di sisi aplikasi/jaringan.
- Parameter tanpa skema hanya dikenali lewat namanya (url, host, callback, dll).
  Nama seperti "urls" atau nama khusus aplikasimu perlu ditambah di src/inspect.c3.
- TLS hanya ke upstream; sisi masuk masih HTTP (taruh di belakang nginx/Caddy).
- Satu proses per koneksi (dibatasi --max-conn); satu request per koneksi.
  Tidak mendukung WebSocket, upload multipart, atau body lebih dari 64 KiB.
- Proyek belum diaudit. Jalankan mode --monitor dulu sebelum dipakai memblokir.
