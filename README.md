# DGSign Simple

DGSign Simple adalah aplikasi web sederhana untuk request Digital ID, approval admin, tanda tangan PDF visual, tanda tangan digital PDF dengan pyHanko, riwayat dokumen, dan verifikasi dokumen.

## Teknologi

- Python Flask
- MySQL / Laragon MySQL
- mysql-connector-python
- Bootstrap CDN
- Werkzeug security
- pyotp dan qrcode
- Pillow
- PyMuPDF
- pyHanko
- cryptography

## Cara Menjalankan di Windows

1. Masuk ke folder project:

   ```bash
   cd dgsign-simple
   ```

2. Buat virtual environment:

   ```bash
   python -m venv venv
   ```

3. Aktifkan virtual environment:

   ```bash
   venv\Scripts\activate
   ```

4. Install library:

   ```bash
   pip install -r requirements.txt
   ```

5. Jalankan MySQL di Laragon.

6. Import `database.sql` melalui phpMyAdmin.

7. Jalankan aplikasi:

   ```bash
   python app.py
   ```

8. Buka browser:

   ```text
   http://127.0.0.1:5000
   ```

## SSL Lokal (HTTPS)

Aplikasi ini sudah dikonfigurasi untuk jalan lewat HTTPS lokal secara otomatis.

- CA certificate: `certs/ca/ca_certificate.crt`
- SSL certificate server: `certs/ssl/localhost_cert.pem`
- SSL private key server: `certs/ssl/localhost_key.pem`

Saat `python app.py` dijalankan, aplikasi akan:

1. Membuat CA lokal jika belum ada.
2. Membuat sertifikat SSL lokal jika belum ada.
3. Menjalankan Flask dengan `ssl_context`.

URL default yang dipakai:

```text
https://127.0.0.1:5000
```

atau:

```text
https://localhost:5000
```

Jika browser menampilkan warning, itu normal untuk sertifikat lokal yang belum dipercaya oleh sistem operasi atau browser.

### Cara Menggunakan SSL Lokal

1. Jalankan aplikasi:

   ```bash
   python app.py
   ```

2. Buka:

   ```text
   https://127.0.0.1:5000
   ```

3. Jika muncul warning certificate, lanjutkan sementara atau install CA lokal agar trusted.

### Agar Sertifikat Menjadi Trusted

Import file `certs/ca/ca_certificate.crt` ke trust store sistem.

#### macOS

1. Buka `Keychain Access`.
2. Import file `certs/ca/ca_certificate.crt`.
3. Masukkan ke keychain `System` atau `login`.
4. Buka certificate tersebut, ubah `Trust` menjadi `Always Trust`.
5. Tutup lalu buka ulang browser.

#### Windows

1. Buka file `certs/ca/ca_certificate.crt`.
2. Klik `Install Certificate`.
3. Pilih `Local Machine` jika perlu.
4. Simpan ke `Trusted Root Certification Authorities`.
5. Selesaikan wizard lalu restart browser.

### Konfigurasi Host/Port SSL

Bisa diubah lewat environment variable:

```bash
SSL_HOST=127.0.0.1
SSL_PORT=5000
SSL_CERT_PATH=certs/ssl/localhost_cert.pem
SSL_KEY_PATH=certs/ssl/localhost_key.pem
python app.py
```

### Regenerate Sertifikat SSL

Kalau ingin membuat ulang sertifikat lokal:

1. Hapus file berikut:
   - `certs/ssl/localhost_cert.pem`
   - `certs/ssl/localhost_key.pem`
2. Jalankan ulang:

   ```bash
   python app.py
   ```

Sertifikat SSL lokal akan dibuat ulang otomatis memakai CA lokal yang ada.

## Login Admin

- Email: `admin@gmail.com`
- Password: `admin123`

Setelah login pertama, admin wajib setup Google Authenticator.

## Alur Penggunaan

1. User register dan login.
2. User setup Google Authenticator.
3. User request Digital ID.
4. Admin login, setup OTP, lalu approve request Digital ID.
5. Saat approve, admin memasukkan passphrase user untuk membuat file `.p12`.
6. User download `.p12` jika diperlukan.
7. User upload PDF dan gambar tanda tangan.
8. Aplikasi menambahkan tanda tangan visual ke halaman terakhir PDF.
9. Aplikasi menandatangani PDF final menggunakan pyHanko.
10. User download PDF signed.
11. Buka PDF di WPS/Foxit/Adobe dan cek panel signature.

## Catatan Signature

Status signature bisa tampil `unknown` atau `untrusted` jika CA DGSign Simple belum diimport sebagai trusted certificate di aplikasi PDF reader. Yang penting panel signature mendeteksi bahwa PDF sudah ditandatangani secara digital.

CA certificate dapat diunduh dari menu `Download CA Certificate`.
