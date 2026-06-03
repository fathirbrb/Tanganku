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

