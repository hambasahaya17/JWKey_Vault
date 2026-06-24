import os
import time
import base64

from flask import Flask, request, redirect, url_for, make_response, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

app = Flask(__name__)

FLAG = os.environ.get("FLAG", "LKSP{set_the_FLAG_env_var_on_railway}")

# ----------------------------------------------------------------------
# Server's own RSA keypair. Tokens issued by /login are signed with the
# PRIVATE key. Verification is supposed to always use the PUBLIC key.
# ----------------------------------------------------------------------
SERVER_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SERVER_PUBLIC_KEY = SERVER_PRIVATE_KEY.public_key()

# ----------------------------------------------------------------------
# In-memory "database". Admin exists but has a random, unguessable
# password -> you cannot just log in as admin, you have to forge a token.
# ----------------------------------------------------------------------
USERS = {
    "admin": {
        "password_hash": generate_password_hash(os.urandom(16).hex()),
        "role": "admin",
    }
}


def register_user(username, password):
    if username in USERS:
        return False
    USERS[username] = {"password_hash": generate_password_hash(password), "role": "user"}
    return True


def b64url_decode(data):
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def jwk_to_public_key(jwk):
    n = int.from_bytes(b64url_decode(jwk["n"]), "big")
    e = int.from_bytes(b64url_decode(jwk["e"]), "big")
    return RSAPublicNumbers(e, n).public_key()


def create_token(username, role):
    payload = {"username": username, "role": role, "iat": int(time.time())}
    return jwt.encode(payload, SERVER_PRIVATE_KEY, algorithm="RS256")


def verify_token(token):
    """
    *** Intentionally vulnerable verification logic ***

    If the JWT header carries an embedded 'jwk' field, this function
    trusts it and uses THAT key to check the signature, instead of
    always using the server's known public key.

    Because an attacker fully controls a self-generated keypair, they
    can sign a token with their own private key, embed the matching
    public key as the 'jwk' header claim, and the server will happily
    "verify" the signature against the attacker's own key.
    """
    header = jwt.get_unverified_header(token)

    if header.get("alg") != "RS256":
        raise jwt.InvalidAlgorithmError("alg not allowed")

    if "jwk" in header:
        key = jwk_to_public_key(header["jwk"])
    else:
        key = SERVER_PUBLIC_KEY

    return jwt.decode(token, key=key, algorithms=["RS256"])


def get_token_from_request():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return request.cookies.get("token")


# ---------------------------------------------------------------------
# Minimal UI
# ---------------------------------------------------------------------
PAGE = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>JWKey Vault</title>
<style>
  body { background:#0d1117; color:#c9d1d9; font-family: ui-monospace, Consolas, monospace; margin:0; }
  .wrap { max-width:640px; margin: 60px auto; padding: 24px; background:#161b22; border:1px solid #30363d; border-radius:8px; }
  a { color:#58a6ff; text-decoration:none; margin-right:12px;}
  input, textarea { background:#0d1117; border:1px solid #30363d; color:#c9d1d9; padding:8px; border-radius:6px; margin:6px 0; width:100%; box-sizing:border-box; font-family:inherit;}
  button { background:#238636; color:white; border:none; padding:8px 16px; border-radius:6px; cursor:pointer; margin-top:8px;}
  nav { margin-bottom: 24px; }
  h1,h2 { color:#58a6ff; }
</style>
</head>
<body>
<div class="wrap">
  <nav>
    <a href="/">home</a>
    <a href="/register">register</a>
    <a href="/login">login</a>
    <a href="/profile">profile</a>
    <a href="/admin">admin panel</a>
  </nav>
  {{ content|safe }}
</div>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(
        PAGE,
        content="""
        <h1>JWKey Vault</h1>
        <p>Internal auth microservice. Register a normal account, log in,
        and try to get into the <a href="/admin">admin panel</a>.</p>
        <p>Tokens are RS256-signed JWTs.</p>
        """,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            error = "username and password required"
        elif not register_user(username, password):
            error = "username already taken"
        else:
            return redirect(url_for("login"))
    return render_template_string(
        PAGE,
        content=f"""
        <h2>Register</h2>
        {f'<p style="color:#f85149">{error}</p>' if error else ''}
        <form method="POST">
          <input name="username" placeholder="username" required>
          <input name="password" type="password" placeholder="password" required>
          <button type="submit">Register</button>
        </form>
        """,
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = USERS.get(username)
        if not user or not check_password_hash(user["password_hash"], password):
            error = "invalid credentials"
        else:
            token = create_token(username, user["role"])
            resp = make_response(redirect(url_for("profile")))
            resp.set_cookie("token", token, httponly=False)
            return resp
    return render_template_string(
        PAGE,
        content=f"""
        <h2>Login</h2>
        {f'<p style="color:#f85149">{error}</p>' if error else ''}
        <form method="POST">
          <input name="username" placeholder="username" required>
          <input name="password" type="password" placeholder="password" required>
          <button type="submit">Login</button>
        </form>
        """,
    )


@app.route("/profile")
def profile():
    token = get_token_from_request()
    if not token:
        return redirect(url_for("login"))
    try:
        payload = verify_token(token)
    except Exception as e:
        return render_template_string(PAGE, content=f"<p style='color:#f85149'>invalid token: {e}</p>")
    return render_template_string(
        PAGE,
        content=f"""
        <h2>Profile</h2>
        <p>username: {payload.get('username')}</p>
        <p>role: {payload.get('role')}</p>
        <p>your token:</p>
        <textarea readonly rows="4">{token}</textarea>
        """,
    )


@app.route("/admin")
def admin():
    token = get_token_from_request()
    if not token:
        return redirect(url_for("login"))
    try:
        payload = verify_token(token)
    except Exception as e:
        return render_template_string(PAGE, content=f"<p style='color:#f85149'>invalid token: {e}</p>"), 401
    if payload.get("role") != "admin":
        return render_template_string(PAGE, content="<p style='color:#f85149'>access denied: admins only.</p>"), 403
    return render_template_string(
        PAGE,
        content=f"""
        <h2>Admin Panel</h2>
        <p>Welcome, {payload.get('username')}. Here is your flag:</p>
        <p style="font-size:1.3em;color:#3fb950">{FLAG}</p>
        """,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
