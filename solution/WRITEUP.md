# Writeup — JWKey Vault (JWT JWK Header Injection)

## Kelas Kerentanan

**JWT Header Injection via Embedded JWK** (kadang disebut juga
"JWK Set parameter injection" varian self-contained, tanpa perlu SSRF/`jku`).
Dibahas di PortSwigger Web Security Academy ("JWT attacks — JWK header
injection") dan cukup sering muncul di CTF modern karena banyak
implementasi custom JWT verification yang lupa membatasi header yang
dipercaya.

## Root Cause

Di `app.py`, fungsi `verify_token()`:

```python
header = jwt.get_unverified_header(token)

if header.get("alg") != "RS256":
    raise jwt.InvalidAlgorithmError("alg not allowed")

if "jwk" in header:
    key = jwk_to_public_key(header["jwk"])   # <-- BUG
else:
    key = SERVER_PUBLIC_KEY

return jwt.decode(token, key=key, algorithms=["RS256"])
```

Server seharusnya **selalu** memverifikasi signature menggunakan public
key miliknya sendiri (`SERVER_PUBLIC_KEY`). Tapi karena ada cek
`if "jwk" in header`, attacker bisa menyisipkan public key buatan
sendiri ke header JWT, lalu menandatangani token itu dengan private key
pasangannya. Server akan mengambil key dari header (milik attacker),
dan tentu saja signature-nya valid — karena attacker memang menandatangani
dengan key itu sendiri.

Akibatnya, attacker bisa membuat token apapun dengan claim apapun,
termasuk `"role": "admin"`.

## Langkah Eksploitasi

1. Generate keypair RSA sendiri.
2. Susun JWT header:
   ```json
   {"alg": "RS256", "typ": "JWT", "jwk": {"kty": "RSA", "n": "<base64url n>", "e": "AQAB"}}
   ```
3. Susun payload:
   ```json
   {"username": "attacker", "role": "admin"}
   ```
4. Tanda tangani token dengan **private key milik attacker sendiri**.
5. Kirim ke `/admin` lewat header `Authorization: Bearer <token>` (atau cookie `token`).
6. Server membaca `jwk` dari header, membangun public key dari situ,
   memverifikasi signature (cocok, karena memang attacker yang
   menandatangani), lalu mempercayai `role: admin` di payload.
7. Flag muncul.

Script otomatis: lihat `solution/exploit.py`.

```bash
python3 solution/exploit.py https://<deployment-url>
```

## Mitigasi (untuk pembelajaran)

- **Jangan pernah** menentukan verification key berdasarkan data yang
  berasal dari token itu sendiri (header `jwk`, `jku`, `kid` tanpa
  whitelist, dsb).
- Selalu verifikasi JWT menggunakan key yang **sudah diketahui dan
  dipercaya oleh server sebelumnya** (hardcoded / dari secret store),
  terlepas dari apa yang ada di header token.
- Jika memang butuh mendukung `jku`, validasi URL terhadap whitelist
  domain yang ketat dan idealnya pin ke key tertentu (`kid`) yang sudah
  dikenal.
- Gunakan library JWT yang sudah matang dan jangan menulis ulang logic
  pemilihan key secara manual kecuali benar-benar perlu.
