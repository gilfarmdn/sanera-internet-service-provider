# Sanera Network Intelligence — MVP

Pemantauan router MikroTik untuk ISP lokal: membaca kondisi router dan trafik setiap menit,
lalu (minggu 2–3) mendeteksi gangguan dan mengirim peringatan ke Telegram.

## Status minggu 1

| Bagian | Isi | Modul Sanera |
|---|---|---|
| `app/core` | konfigurasi, login, token, enkripsi kredensial, koneksi DB per tenant, log audit | Cloud Shell |
| `app/connect` | klien RouterOS hanya-baca, kolektor paralel, validasi alamat router | Sanera Connect |
| `app/api` | REST API: login, site, perangkat, metrik, trafik interface | Cloud Shell |
| `app/ai_engine` | (minggu 2) deteksi anomali | Sanera AI Engine |
| `db/` | skema PostgreSQL + Row-Level Security | Data Platform |

## Keamanan yang sudah terpasang

- **Isolasi antar-ISP di level database.** Row-Level Security membuat aplikasi hanya melihat data
  tenant yang login, meskipun ada bug di kode. Tanpa tenant terpasang, query mengembalikan 0 baris.
- **Role database terbatas.** Aplikasi tersambung sebagai `sanera_app` (bukan superuser), tidak bisa
  mengubah atau menghapus log audit.
- **Kredensial router dienkripsi** (Fernet) dan tidak pernah dikirim lewat API. Kunci bisa dirotasi.
- **Akses router hanya-baca, dua lapis:** user router di grup read-only, dan klien Sanera hanya
  mengizinkan daftar path baca.
- **Alamat router dibatasi ke jaringan VPN** (`ALLOWED_ROUTER_NETWORKS`), supaya fitur tambah router
  tidak bisa dipakai memindai host lain.
- **Password user di-hash scrypt**, login dibatasi 5 kali gagal per 15 menit, waktu respons login sama
  untuk email terdaftar maupun tidak.
- API hanya terbuka di `127.0.0.1`. Untuk diakses publik, pasang reverse proxy HTTPS (minggu 3).

## Menjalankan (Docker Desktop di Windows atau Docker di VPS)

```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"       # → JWT_SECRET
python -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"  # → CREDENTIAL_KEYS
# isi .env, lalu:
docker compose up -d --build
docker compose run --rm admin create-tenant --name "ISP Uji" --email anda@contoh.id --full-name "Nama Anda"
```

Buka http://127.0.0.1:8000/docs → `POST /auth/login` → tombol **Authorize** → tempel token.
Lalu `POST /sites`, `POST /devices`, `POST /devices/{id}/test`. Setelah 2 menit,
`GET /devices/{id}/interfaces` menampilkan trafik per interface.

Uji kode: `pip install -r requirements-dev.txt && pytest`

Perintah operator lain:
```bash
docker compose run --rm admin list-tenants
docker compose run --rm admin reset-password --email anda@contoh.id
```

### Database kosong ("relation tenants does not exist")
Skrip di `db/` hanya berjalan sekali, saat volume database pertama kali dibuat. Skrip ini
dimasukkan ke image database (`db/Dockerfile`), jadi setiap kali `db/` diubah, bangun ulang:
```bash
docker compose down -v          # HAPUS seluruh isi database — hanya untuk data uji!
docker compose up -d --build
```
Layanan `db` baru dianggap sehat setelah role `sanera_app` dan tabel `tenants` ada, jadi
`app` dan `admin` tidak akan jalan di atas database yang kosong.

## Router lab: MikroTik CHR di VirtualBox

1. Unduh image CHR (format `.vdi`) dari mikrotik.com/download, buat VM Linux 64-bit dengan disk itu.
2. Adapter 1: **Host-only** (jaringan 192.168.56.0/24). Login `admin` tanpa password, set password baru.
3. Di `.env` untuk lab: `ALLOWED_ROUTER_NETWORKS=192.168.56.0/24`.
4. Buat user hanya-baca untuk Sanera (jalankan di terminal router):

```
/user group add name=sanera-ro policy=read,api
/user add name=sanera-ro group=sanera-ro password=GANTI-PASSWORD-PANJANG
/ip service set api disabled=no address=192.168.56.0/24
```

Daftarkan router di Sanera dengan host = IP CHR, username `sanera-ro`, port 8728.

## Router ISP sungguhan: lewat WireGuard (RouterOS v7)

Router ISP biasanya di balik NAT, jadi router yang menyambung keluar ke server Sanera.
Di server: WireGuard dengan alamat `10.8.0.1/16`, port 51820. Di router ISP:

```
/interface wireguard add name=wg-sanera listen-port=13231
/interface wireguard peers add interface=wg-sanera public-key="KUNCI_PUBLIK_SERVER" \
    endpoint-address=IP_VPS endpoint-port=51820 allowed-address=10.8.0.1/32 persistent-keepalive=25s
/ip address add address=10.8.0.2/16 interface=wg-sanera
/user group add name=sanera-ro policy=read,api
/user add name=sanera-ro group=sanera-ro password=GANTI address=10.8.0.1/32
/ip service set api disabled=no address=10.8.0.1/32
```

API router hanya menerima koneksi dari IP server Sanera di dalam terowongan. Untuk RouterOS v6
(tanpa WireGuard) pakai L2TP/IPsec atau SSTP; panduannya menyusul di minggu 4.

## Berikutnya

- **Minggu 2:** sesi PPPoE/Hotspot, impor pelanggan CSV, aturan peringatan + bot Telegram, deteksi anomali v1.
- **Minggu 3:** laporan harian LLM, dasbor web, reverse proxy HTTPS, demo ke calon ISP.
- **Minggu 4:** pasang di ISP pilot.
