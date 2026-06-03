import hashlib
import ipaddress
import os
from datetime import datetime, timedelta
from functools import wraps

import fitz
import mysql.connector
import pyotp
import qrcode
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config

app = Flask(__name__)
app.config.from_object(Config)

PDF_EXTENSIONS = {"pdf"}
IMAGE_EXTENSIONS = {"png", "jpg", "jpeg"}


def db():
    return mysql.connector.connect(
        host=app.config["DB_HOST"],
        user=app.config["DB_USER"],
        password=app.config["DB_PASSWORD"],
        database=app.config["DB_NAME"],
    )


def query_one(sql, params=None):
    conn = db()
    cur = conn.cursor(dictionary=True)
    cur.execute(sql, params or ())
    row = cur.fetchone()
    cur.close()
    conn.close()
    return row


def query_all(sql, params=None):
    conn = db()
    cur = conn.cursor(dictionary=True)
    cur.execute(sql, params or ())
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows


def execute(sql, params=None):
    conn = db()
    cur = conn.cursor()
    cur.execute(sql, params or ())
    conn.commit()
    last_id = cur.lastrowid
    cur.close()
    conn.close()
    return last_id


def allowed_file(filename, allowed):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed


def make_filename(prefix, filename):
    name = secure_filename(filename)
    stamp = datetime.now().strftime("%Y%m%d%H%M%S%f")
    return f"{prefix}_{stamp}_{name}"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_admin_user():
    existing = query_one(
        "SELECT id_user FROM users WHERE email=%s", ("admin@gmail.com",)
    )
    if not existing:
        execute(
            "INSERT INTO users (nama, email, password, role) VALUES (%s, %s, %s, %s)",
            (
                "Administrator",
                "admin@gmail.com",
                generate_password_hash("admin123"),
                "admin",
            ),
        )


def generate_ca_if_not_exists():
    os.makedirs("certs/ca", exist_ok=True)
    key_path = "certs/ca/ca_private_key.pem"
    cert_path = "certs/ca/ca_certificate.pem"
    crt_path = "certs/ca/ca_certificate.crt"
    if (
        os.path.exists(key_path)
        and os.path.exists(cert_path)
        and os.path.exists(crt_path)
    ):
        return

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DGSign Simple"),
            x509.NameAttribute(NameOID.COMMON_NAME, "DGSign Simple CA"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow() - timedelta(days=1))
        .not_valid_after(datetime.utcnow() + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )

    key_bytes = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    with open(key_path, "wb") as file:
        file.write(key_bytes)
    with open(cert_path, "wb") as file:
        file.write(cert_bytes)
    with open(crt_path, "wb") as file:
        file.write(cert_bytes)


def generate_user_certificate(user_id, user_name, user_email, passphrase):
    os.makedirs("certs/users", exist_ok=True)
    with open("certs/ca/ca_private_key.pem", "rb") as file:
        ca_key = serialization.load_pem_private_key(file.read(), password=None)
    with open("certs/ca/ca_certificate.pem", "rb") as file:
        ca_cert = x509.load_pem_x509_certificate(file.read())

    user_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DGSign Simple"),
            x509.NameAttribute(NameOID.COMMON_NAME, user_name),
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, user_email),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(user_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow() - timedelta(days=1))
        .not_valid_after(datetime.utcnow() + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    cert_path = f"certs/users/user_{user_id}_certificate.pem"
    p12_path = f"certs/users/user_{user_id}.p12"
    with open(cert_path, "wb") as file:
        file.write(cert.public_bytes(serialization.Encoding.PEM))

    p12_bytes = pkcs12.serialize_key_and_certificates(
        name=f"DGSign User {user_id}".encode(),
        key=user_key,
        cert=cert,
        cas=[ca_cert],
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode()),
    )
    with open(p12_path, "wb") as file:
        file.write(p12_bytes)
    return cert_path, p12_path


def generate_ssl_certificate_if_not_exists():
    ssl_dir = "certs/ssl"
    os.makedirs(ssl_dir, exist_ok=True)
    cert_path = app.config["SSL_CERT_PATH"]
    key_path = app.config["SSL_KEY_PATH"]
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return cert_path, key_path

    with open("certs/ca/ca_private_key.pem", "rb") as file:
        ca_key = serialization.load_pem_private_key(file.read(), password=None)
    with open("certs/ca/ca_certificate.pem", "rb") as file:
        ca_cert = x509.load_pem_x509_certificate(file.read())

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Tanganku"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    san_entries = [
        x509.DNSName("localhost"),
        x509.DNSName("127.0.0.1"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow() - timedelta(days=1))
        .not_valid_after(datetime.utcnow() + timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    key_bytes = server_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    with open(key_path, "wb") as file:
        file.write(key_bytes)
    with open(cert_path, "wb") as file:
        file.write(cert_bytes)
    return cert_path, key_path


def add_visual_signature(
    input_pdf, output_pdf, signer_name, email, document_hash, signature_image_path=None
):
    doc = fitz.open(input_pdf)
    page = doc[-1]
    rect = page.rect
    box_width = 230
    box_height = 118
    margin = 36
    box = fitz.Rect(
        rect.width - box_width - margin,
        rect.height - box_height - margin,
        rect.width - margin,
        rect.height - margin,
    )

    page.draw_rect(box, color=(0.12, 0.2, 0.35), fill=(1, 1, 1), width=0.8)
    if signature_image_path and os.path.exists(signature_image_path):
        image_box = fitz.Rect(box.x0 + 10, box.y0 + 12, box.x0 + 98, box.y0 + 50)
        page.insert_image(
            image_box, filename=signature_image_path, keep_proportion=True
        )

    text = (
        f"DIGITALLY SIGNED\n"
        f"{signer_name}\n"
        f"{email}\n"
        f"{datetime.now().strftime('%d-%m-%Y %H:%M')}\n"
        f"Hash: {document_hash[:18]}...\n"
        f"Status: Signed"
    )
    page.insert_textbox(
        fitz.Rect(box.x0 + 10, box.y0 + 52, box.x1 - 10, box.y1 - 8),
        text,
        fontsize=7.2,
        fontname="helv",
        color=(0.08, 0.12, 0.2),
        align=fitz.TEXT_ALIGN_LEFT,
    )
    doc.save(output_pdf, deflate=True)
    doc.close()


def sign_pdf_with_certificate(input_pdf, output_pdf, p12_path, passphrase):
    signer = signers.SimpleSigner.load_pkcs12(
        pfx_file=p12_path,
        passphrase=passphrase.encode(),
    )
    metadata = signers.PdfSignatureMetadata(
        field_name="Signature1",
        reason="Dokumen ditandatangani melalui DGSign Simple",
        location="Indonesia",
    )
    with open(input_pdf, "rb") as inf, open(output_pdf, "wb") as outf:
        writer = IncrementalPdfFileWriter(inf)
        signers.PdfSigner(metadata, signer=signer).sign_pdf(writer, output=outf)


def signature_detected(path):
    with open(path, "rb") as file:
        data = file.read()
    return b"/ByteRange" in data and b"/Sig" in data


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "id_user" not in session:
            flash("Silakan login terlebih dahulu.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def otp_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("otp_verified"):
            flash("Verifikasi OTP diperlukan.", "warning")
            return redirect(url_for("verify_otp"))
        return fn(*args, **kwargs)

    return wrapper


def user_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if session.get("role") != "user":
            flash("Halaman ini hanya untuk user.", "danger")
            return redirect(url_for("index"))
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Halaman ini hanya untuk admin.", "danger")
            return redirect(url_for("index"))
        return fn(*args, **kwargs)

    return wrapper


@app.route("/")
def index():
    if "id_user" in session and session.get("otp_verified"):
        if session.get("role") == "admin":
            return redirect(url_for("admin_dashboard"))
        return redirect(url_for("user_dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        nama = request.form["nama"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        confirm = request.form["confirm_password"]
        if password != confirm:
            flash("Konfirmasi password tidak sama.", "danger")
        elif query_one("SELECT id_user FROM users WHERE email=%s", (email,)):
            flash("Email sudah terdaftar.", "danger")
        else:
            execute(
                "INSERT INTO users (nama, email, password) VALUES (%s, %s, %s)",
                (nama, email, generate_password_hash(password)),
            )
            flash("Registrasi berhasil. Silakan login.", "success")
            return redirect(url_for("login"))
    return render_template("auth/register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        user = query_one("SELECT * FROM users WHERE email=%s", (email,))
        if not user or not check_password_hash(user["password"], password):
            flash("Email atau password salah.", "danger")
            return render_template("auth/login.html")

        session.clear()
        session["pending_user_id"] = user["id_user"]
        if not user["otp_enabled"]:
            return redirect(url_for("setup_otp"))
        return redirect(url_for("verify_otp"))
    return render_template("auth/login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Anda sudah logout.", "info")
    return redirect(url_for("login"))


@app.route("/setup-otp", methods=["GET", "POST"])
def setup_otp():
    user_id = session.get("pending_user_id") or session.get("id_user")
    if not user_id:
        return redirect(url_for("login"))
    user = query_one("SELECT * FROM users WHERE id_user=%s", (user_id,))
    secret = user["otp_secret"] or pyotp.random_base32()
    if not user["otp_secret"]:
        execute("UPDATE users SET otp_secret=%s WHERE id_user=%s", (secret, user_id))

    otp_uri = pyotp.TOTP(secret).provisioning_uri(
        name=user["email"], issuer_name="DGSign Simple"
    )
    qr_dir = os.path.join(app.config["UPLOAD_FOLDER"], "signatures")
    os.makedirs(qr_dir, exist_ok=True)
    qr_path = os.path.join(qr_dir, f"otp_{user_id}.png")
    qrcode.make(otp_uri).save(qr_path)

    if request.method == "POST":
        kode = request.form["otp_code"].strip()
        if pyotp.TOTP(secret).verify(kode, valid_window=1):
            execute("UPDATE users SET otp_enabled=1 WHERE id_user=%s", (user_id,))
            session.clear()
            session["id_user"] = user["id_user"]
            session["nama"] = user["nama"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            session["otp_verified"] = True
            return redirect(url_for("index"))
        flash("Kode OTP tidak valid.", "danger")
    return render_template(
        "user/setup_otp.html", secret=secret, qr_path=qr_path.replace("\\", "/")
    )


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    user_id = session.get("pending_user_id")
    if not user_id:
        return redirect(url_for("login"))
    user = query_one("SELECT * FROM users WHERE id_user=%s", (user_id,))
    if request.method == "POST":
        kode = request.form["otp_code"].strip()
        if pyotp.TOTP(user["otp_secret"]).verify(kode, valid_window=1):
            session.clear()
            session["id_user"] = user["id_user"]
            session["nama"] = user["nama"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            session["otp_verified"] = True
            return redirect(url_for("index"))
        flash("Kode OTP salah.", "danger")
    return render_template("auth/verify_otp.html")


@app.route("/dashboard")
@login_required
@otp_required
@user_required
def user_dashboard():
    latest_request = query_one(
        "SELECT * FROM digital_id_requests WHERE id_user=%s ORDER BY created_at DESC LIMIT 1",
        (session["id_user"],),
    )
    total_docs = query_one(
        "SELECT COUNT(*) total FROM documents WHERE id_user=%s", (session["id_user"],)
    )
    return render_template(
        "user/dashboard.html",
        latest_request=latest_request,
        total_docs=total_docs["total"],
    )


@app.route("/request-digital-id", methods=["GET", "POST"])
@login_required
@otp_required
@user_required
def request_digital_id():
    if request.method == "POST":
        role = request.form["role_digital_id"]
        passphrase = request.form["passphrase"]
        confirm = request.form["confirm_passphrase"]
        if not passphrase:
            flash("Passphrase wajib diisi.", "danger")
        elif passphrase != confirm:
            flash("Konfirmasi passphrase tidak sama.", "danger")
        else:
            execute(
                "INSERT INTO digital_id_requests (id_user, role_digital_id, passphrase_hash) VALUES (%s, %s, %s)",
                (session["id_user"], role, generate_password_hash(passphrase)),
            )
            flash("Request Digital ID berhasil dikirim.", "success")
            return redirect(url_for("status_digital_id"))
    return render_template("user/request_digital_id.html")


@app.route("/status-digital-id")
@login_required
@otp_required
@user_required
def status_digital_id():
    requests = query_all(
        "SELECT * FROM digital_id_requests WHERE id_user=%s ORDER BY created_at DESC",
        (session["id_user"],),
    )
    return render_template("user/status_digital_id.html", requests=requests)


@app.route("/download-p12/<int:request_id>")
@login_required
@otp_required
def download_p12(request_id):
    req = query_one(
        "SELECT * FROM digital_id_requests WHERE id_request=%s", (request_id,)
    )
    if not req or req["status"] != "approved":
        flash("File .p12 tidak tersedia.", "danger")
        return redirect(url_for("status_digital_id"))
    if session["role"] != "admin" and req["id_user"] != session["id_user"]:
        flash("Akses ditolak.", "danger")
        return redirect(url_for("index"))
    return send_file(req["p12_path"], as_attachment=True)


@app.route("/download-ca")
@login_required
@otp_required
def download_ca():
    return send_file("certs/ca/ca_certificate.crt", as_attachment=True)


@app.route("/sign-document", methods=["GET", "POST"])
@login_required
@otp_required
@user_required
def sign_document():
    approved_ids = query_all(
        "SELECT * FROM digital_id_requests WHERE id_user=%s AND status='approved' ORDER BY approved_at DESC",
        (session["id_user"],),
    )
    if request.method == "POST":
        pdf = request.files.get("pdf_file")
        image = request.files.get("signature_image")
        request_id = request.form.get("id_request")
        signer_name = request.form["signer_name"].strip()
        passphrase = request.form["passphrase"]
        req = query_one(
            "SELECT * FROM digital_id_requests WHERE id_request=%s AND id_user=%s AND status='approved'",
            (request_id, session["id_user"]),
        )
        if (
            not pdf
            or pdf.filename == ""
            or not allowed_file(pdf.filename, PDF_EXTENSIONS)
        ):
            flash("Dokumen wajib berupa PDF.", "danger")
        elif not req:
            flash("Digital ID approved tidak ditemukan.", "danger")
        elif not check_password_hash(req["passphrase_hash"], passphrase):
            flash("Passphrase Digital ID salah.", "danger")
        elif (
            image
            and image.filename
            and not allowed_file(image.filename, IMAGE_EXTENSIONS)
        ):
            flash("Format gambar tanda tangan harus PNG/JPG/JPEG.", "danger")
        else:
            original_name = make_filename("original", pdf.filename)
            original_path = os.path.join(
                app.config["UPLOAD_FOLDER"], "original", original_name
            )
            pdf.save(original_path)
            doc_hash = sha256_file(original_path)

            image_path = None
            if image and image.filename:
                image_name = make_filename("signature", image.filename)
                image_path = os.path.join(
                    app.config["UPLOAD_FOLDER"], "signatures", image_name
                )
                image.save(image_path)

            base_name = os.path.splitext(original_name)[0]
            visual_path = os.path.join(
                app.config["UPLOAD_FOLDER"], "visual", f"{base_name}_visual.pdf"
            )
            signed_path = os.path.join(
                app.config["UPLOAD_FOLDER"], "signed", f"{base_name}_signed.pdf"
            )
            try:
                add_visual_signature(
                    original_path,
                    visual_path,
                    signer_name,
                    session["email"],
                    doc_hash,
                    image_path,
                )
                sign_pdf_with_certificate(
                    visual_path, signed_path, req["p12_path"], passphrase
                )
                execute(
                    """
                    INSERT INTO documents
                    (id_user, id_request, original_filename, original_file_path, visual_file_path, signed_file_path,
                     signature_image_path, document_hash, signer_name, signature_text, status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'Signed')
                    """,
                    (
                        session["id_user"],
                        request_id,
                        pdf.filename,
                        original_path,
                        visual_path,
                        signed_path,
                        image_path,
                        doc_hash,
                        signer_name,
                        "Dokumen ditandatangani melalui DGSign Simple",
                    ),
                )
                flash("Dokumen berhasil ditandatangani secara digital.", "success")
                return redirect(url_for("history"))
            except Exception as exc:
                flash(f"Gagal menandatangani PDF: {exc}", "danger")
    return render_template("user/sign_document.html", approved_ids=approved_ids)


@app.route("/history")
@login_required
@otp_required
@user_required
def history():
    docs = query_all(
        "SELECT * FROM documents WHERE id_user=%s ORDER BY created_at DESC",
        (session["id_user"],),
    )
    return render_template("user/history.html", docs=docs)


@app.route("/download-signed/<int:document_id>")
@login_required
@otp_required
def download_signed(document_id):
    doc = query_one("SELECT * FROM documents WHERE id_document=%s", (document_id,))
    if not doc:
        flash("Dokumen tidak ditemukan.", "danger")
        return redirect(url_for("index"))
    if session["role"] != "admin" and doc["id_user"] != session["id_user"]:
        flash("Akses ditolak.", "danger")
        return redirect(url_for("index"))
    return send_file(doc["signed_file_path"], as_attachment=True)


@app.route("/verify-document", methods=["GET", "POST"])
@login_required
@otp_required
def verify_document():
    result = None
    if request.method == "POST":
        pdf = request.files.get("pdf_file")
        if (
            not pdf
            or pdf.filename == ""
            or not allowed_file(pdf.filename, PDF_EXTENSIONS)
        ):
            flash("Upload file PDF untuk verifikasi.", "danger")
        else:
            temp_name = make_filename("verify", pdf.filename)
            temp_path = os.path.join(app.config["UPLOAD_FOLDER"], "original", temp_name)
            pdf.save(temp_path)
            doc_hash = sha256_file(temp_path)
            doc = query_one(
                "SELECT * FROM documents WHERE document_hash=%s", (doc_hash,)
            )
            result = {
                "hash": doc_hash,
                "valid": bool(doc),
                "signature": signature_detected(temp_path),
                "document": doc,
            }
    return render_template("user/verify_document.html", result=result)


@app.route("/admin/dashboard")
@login_required
@otp_required
@admin_required
def admin_dashboard():
    stats = {
        "users": query_one("SELECT COUNT(*) total FROM users")["total"],
        "requests": query_one("SELECT COUNT(*) total FROM digital_id_requests")[
            "total"
        ],
        "documents": query_one("SELECT COUNT(*) total FROM documents")["total"],
        "pending": query_one(
            "SELECT COUNT(*) total FROM digital_id_requests WHERE status='pending'"
        )["total"],
    }
    return render_template("admin/dashboard.html", stats=stats)


@app.route("/admin/digital-id-requests")
@login_required
@otp_required
@admin_required
def admin_digital_id_requests():
    requests = query_all("""
        SELECT r.*, u.nama, u.email
        FROM digital_id_requests r
        JOIN users u ON u.id_user = r.id_user
        ORDER BY r.created_at DESC
        """)
    return render_template("admin/digital_id_requests.html", requests=requests)


@app.route("/admin/digital-id-requests/<int:request_id>/<action>", methods=["POST"])
@login_required
@otp_required
@admin_required
def admin_update_digital_id(request_id, action):
    req = query_one(
        """
        SELECT r.*, u.nama, u.email
        FROM digital_id_requests r
        JOIN users u ON u.id_user = r.id_user
        WHERE r.id_request=%s
        """,
        (request_id,),
    )
    if not req:
        flash("Request tidak ditemukan.", "danger")
        return redirect(url_for("admin_digital_id_requests"))

    if action == "approve":
        passphrase = request.form.get("passphrase", "")
        if not passphrase or not check_password_hash(
            req["passphrase_hash"], passphrase
        ):
            flash(
                "Passphrase user wajib diisi dan harus benar untuk membuat .p12.",
                "danger",
            )
        else:
            cert_path, p12_path = generate_user_certificate(
                req["id_user"], req["nama"], req["email"], passphrase
            )
            execute(
                """
                UPDATE digital_id_requests
                SET status='approved', certificate_path=%s, p12_path=%s, approved_at=NOW()
                WHERE id_request=%s
                """,
                (cert_path, p12_path, request_id),
            )
            flash("Digital ID berhasil disetujui dan sertifikat dibuat.", "success")
    elif action in {"reject", "revoke"}:
        status = "rejected" if action == "reject" else "revoked"
        execute(
            "UPDATE digital_id_requests SET status=%s WHERE id_request=%s",
            (status, request_id),
        )
        flash(f"Request berhasil diubah menjadi {status}.", "success")
    return redirect(url_for("admin_digital_id_requests"))


@app.template_filter("basename")
def basename_filter(path):
    return os.path.basename(path or "")


if __name__ == "__main__":
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    generate_ca_if_not_exists()
    ssl_cert_path, ssl_key_path = generate_ssl_certificate_if_not_exists()
    try:
        ensure_admin_user()
    except Exception:
        pass
    app.run(
        debug=True,
        host=app.config["SSL_HOST"],
        port=app.config["SSL_PORT"],
        ssl_context=(ssl_cert_path, ssl_key_path),
    )
