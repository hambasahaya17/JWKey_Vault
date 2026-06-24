# JWKey Vault

Internal auth microservice. Categori: **Web Exploitation / JWT**

## Deskripsi

Aplikasi ini adalah service autentikasi sederhana. Kamu bisa register,
login, lihat profile, dan ada `/admin` panel yang menyimpan flag — tapi
cuma admin yang boleh masuk.

Token yang dipakai adalah JWT yang ditandatangani dengan RS256.

**Goal:** dapatkan flag dari `/admin`.

## Cara pakai

1. Buka `/register` untuk membuat akun.
2. Login di `/login`, kamu akan dapat JWT (disimpan di cookie `token`,
   juga bisa dikirim manual lewat header `Authorization: Bearer <token>`).
3. Cek `/profile` untuk lihat isi token kamu.
4. Coba akses `/admin`.

## Hint

- Akun `admin` sudah ada tapi passwordnya random/tidak bisa ditebak.
- Perhatikan baik-baik bagaimana server memverifikasi signature JWT-mu.
  Apakah ada bagian dari **token itu sendiri** yang dipercaya begitu saja
  oleh server untuk menentukan key verifikasi?

Flag format: `LKSP{...}`
