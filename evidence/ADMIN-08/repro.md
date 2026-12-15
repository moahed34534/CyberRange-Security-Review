# ADMIN-01: Reproduction Steps

## Prerequisites
- Admin account: `admin` / `AdminPass!2026`
- Burp Suite configured to intercept `127.0.0.1:5000`
- Flask app running on `http://127.0.0.1:5000`

## Steps

### 1. Login as Admin
# POST /manage/new
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary123
------WebKitFormBoundary123
Content-Disposition: form-data; name="file"; filename="../poc.exe"
Content-Type: application/octet-stream
HACKED - Arbitrary File Write Proof
------WebKitFormBoundary123--


### 3. Observe the Response
**Before fix:**
- HTTP 302 FOUND (redirect to `/manage`)
- File `poc.exe` appears in `instance/` (outside `instance/uploads/`)

**After fix:**
- HTTP 302 FOUND (redirect to `/manage/new`)
- Flash message: "File type not allowed" or "Invalid filename"
- No file written to disk

### 4. Verify File Location
```powershell
Get-ChildItem "C:\Users\omarf\...\instance\" -Filter "poc.exe"

Before fix: File exists in instance/
After fix: File does not exist
Expected Behavior
Filenames must be sanitized with secure_filename()
Only allowed extensions (.txt, .pdf, .zip, etc.) should be accepted
Files must not escape UPLOAD_FOLDER
Actual Behavior (Before Fix)
f.filename taken verbatim from multipart form
No extension validation
../ sequences allow writing outside UPLOAD_FOLDER
.exe files accepted without restriction
Impact
Arbitrary file write → RCE
Database corruption (cyberrange.sqlite can be overwritten)
Application code replacement (app.py can be overwritten)



---

## 📋 الخطوة 5: ارفع الـ Evidence على GitHub

```powershell
git add evidence/
git commit -m "Add evidence for ADMIN-01 (before/after screenshots + repro.md)"
git push