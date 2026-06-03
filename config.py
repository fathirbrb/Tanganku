import os


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dgsign-simple-dev-key")
    DB_HOST = "localhost"
    DB_USER = "root"
    DB_PASSWORD = ""
    DB_NAME = "dgsign_simple"
    UPLOAD_FOLDER = "static/uploads"
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024
    SSL_HOST = os.environ.get("SSL_HOST", "127.0.0.1")
    SSL_PORT = int(os.environ.get("SSL_PORT", 5000))
    SSL_CERT_PATH = os.environ.get("SSL_CERT_PATH", "certs/ssl/localhost_cert.pem")
    SSL_KEY_PATH = os.environ.get("SSL_KEY_PATH", "certs/ssl/localhost_key.pem")
