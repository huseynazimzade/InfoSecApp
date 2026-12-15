# Parol Meneceri — İnformasiya Təhlükəsizliyi Layihəsi

> **Xəbərdarlıq:** Bu tətbiqlər yalnız təhsil/test məqsədi daşıyır, real parolları saxlamaq üçün istifadə edilməməlidir.

Bu layihə eyni funksionallığa və eyni istifadəçi interfeysinə malik iki müstəqil Flask tətbiqindən ibarətdir:
- **`weak-app`** (Port `5000`): Bilərəkdən zəif kriptoqrafiya və təhlükəsizlik konfiqurasiyası ilə yazılıb.
- **`secure-app`** (Port `5001`): Müasir kriptoqrafiya (Argon2id + AES-256-GCM) və HTTP təhlükəsizlik header-ləri ilə hazırlanıb.

Məqsəd hər iki tətbiqi eyni vaxtda işə salıb **Hashcat** və **OWASP ZAP** kimi alətlərlə test edərək fərqləri ədalətli şəkildə müqayisə etməkdir.

---

## Qovluq strukturu

```text
infoSecApp/
  weak-app/
    app.py
    crypto_utils.py
    requirements.txt
    vault_weak.db          (işə düşəndə avtomatik yaranır)
    static/
    templates/
      base.html, register.html, login.html, vault.html, add_edit.html
  secure-app/
    app.py
    crypto_utils.py
    requirements.txt
    vault_secure.db        (işə düşəndə avtomatik yaranır)
    static/
    templates/
      base.html, register.html, login.html, vault.html, add_edit.html
  README.md
```

---

## İşə salma qaydası

Hər iki tətbiqi paralel işlətmək üçün **iki ayrı terminal** açın:

### 1. `weak-app` (Port 5000)

```bash
cd weak-app
pip install -r requirements.txt
python app.py
```

Brauzerdə açın: `http://127.0.0.1:5000`

### 2. `secure-app` (Port 5001)

```bash
cd secure-app
pip install -r requirements.txt
python app.py
```

Brauzerdə açın: `http://127.0.0.1:5001`

---

## `weak-app` vs `secure-app` Müqayisə Cədvəli

| Xüsusiyyət | `weak-app` (Zəif) | `secure-app` (Güclü) | Təhlükəsizlik təsiri |
| --- | --- | --- | --- |
| **Master parol hash-i** | `hashlib.sha256(password)` (salt-sız) | **Argon2id** (`argon2-cffi` `PasswordHasher`, hər istifadəçi üçün unikal salt) | Salt-sız SHA-256 rainbow table və GPU brute-force hücumlarına qarşı zəifdir; Argon2id yaddaş-çətinliyi (memory-hard) sayəsində qırılmanı kəskin yavaşladır. |
| **Açar törətmə (KDF)** | `hashlib.sha256(password)` (salt-sız) | **Argon2id** low-level (`hash_secret_raw`, `Type.ID`), ayrıca 16 baytlıq salt ilə 32 baytlıq açar | Zəif tətbiqdə eyni parolu olan istifadəçilər eyni açarı alır və açar sürətlə brute-force edilə bilər; güclü tətbiqdə unikal salt + Argon2id KDF işlədilir. |
| **Vault şifrələməsi** | **AES-256-ECB** (IV/nonce yoxdur, AEAD yoxdur) | **AES-256-GCM** (hər qeyd üçün unikal 12 baytlıq nonce + auth tag) | ECB rejimində eyni parollar bazada eyni ciphertext yaradır və dəyişiklik aşkarlanmır; AES-GCM həm məxfiliyi, həm bütövlüyü qoruyur. |
| **HTTP təhlükəsizlik header-ləri** | Yoxdur (Flask default) | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` | Clickjacking, MIME sniffing, XSS təsiri, referrer sızması və brauzer keşləməsinin qarşısı alınır. |
| **Sessiya cookie bayraqları** | Yalnız `session_id` (bayraqsız) | `HttpOnly`, `SameSite=Lax` (HTTPS-də `Secure`) | `HttpOnly` cookie-nin JS ilə oxunmasının qarşısını alır, `SameSite` CSRF riskini azaldır. |
| **Flask `debug` rejimi** | `debug=True` | `debug=False` | Debug rejimi interaktiv Werkzeug konsolunu və ətraflı xəta izlərini açığa çıxara bilər. |
| **Açarın saxlanması** | Yalnız server RAM-da (cookie-də yalnız təsadüfi `session_id`) | Yalnız server RAM-da (cookie-də yalnız təsadüfi `session_id`) | Hər ikisində 5 dəqiqə fəaliyyətsizlikdən sonra sessiya və açar yaddaşdan silinir. |

---

## Kali Linux-da Test İpuçları (Hashcat və OWASP ZAP)

### Hashcat ilə hash müqayisəsi

1. Hər iki tətbiqdə eyni zəif test parolu ilə (məsələn, `password123`) qeydiyyatdan keçin.
2. SQLite verilənlər bazalarından hash-ləri çıxarın:
   ```bash
   sqlite3 weak-app/vault_weak.db "SELECT password_hash FROM users;" > weak_hashes.txt
   sqlite3 secure-app/vault_secure.db "SELECT password_hash FROM users;" > secure_hashes.txt
   ```
3. Hashcat ilə sınaq aparın:
   - `weak-app` (Raw SHA-256, mode `1400`):
     ```bash
     hashcat -m 1400 weak_hashes.txt /usr/share/wordlists/rockyou.txt
     ```
   - `secure-app` (Argon2id, mode `34000`):
     ```bash
     hashcat -m 34000 secure_hashes.txt /usr/share/wordlists/rockyou.txt
     ```

### OWASP ZAP ilə skan müqayisəsi

1. Hər iki tətbiqi işə salın (`127.0.0.1:5000` və `127.0.0.1:5001`).
2. OWASP ZAP-da əvvəlcə `http://127.0.0.1:5000`, sonra `http://127.0.0.1:5001` üzərində **Automated Scan** (və ya Spider + Active Scan) işlədin.
3. `weak-app`-da aşkarlanacaq əsas xəbərdarlıqlar:
   - Missing Anti-clickjacking Header (`X-Frame-Options`)
   - Content Security Policy (CSP) Header Not Set
   - X-Content-Type-Options Header Missing
   - Cookie No HttpOnly Flag / Cookie without SameSite Attribute
   - Re-examine Cache-control Directives
4. `secure-app`-da bu xəbərdarlıqların hamısının aradan qalxdığını müşahidə edəcəksiniz.
