import os
import shutil
import sqlite3
import tempfile
import uuid
from datetime import datetime, timezone

# عزل قاعدة البيانات والنسخ الاحتياطية في مجلد مؤقت تماماً قبل استيراد main
_ISOLATED_DATA_DIR = tempfile.mkdtemp(prefix="albahlas_qa4d_")
os.environ["DATA_DIR"] = _ISOLATED_DATA_DIR
os.environ.setdefault("SECRET_KEY", "qa4d-isolated-secret-key-0123456789-abcdef")
os.environ.setdefault("ADMIN_USERNAME", "qa4d_admin")
os.environ.setdefault("ADMIN_PASSWORD", "Qa4dAdminPass#2026")

from fastapi.testclient import TestClient  # noqa: E402
import main  # noqa: E402


def run_phase_4d_tests():
    # صمام أمان: منع تشغيل الاختبار على أي مسار خارج مجلد الملفات المؤقتة
    temp_root = os.path.abspath(tempfile.gettempdir())
    assert os.path.abspath(main.DATA_DIR).startswith(temp_root), (
        f"تم إيقاف الاختبار لحماية البيانات: DATA_DIR ({main.DATA_DIR}) ليس مجلداً مؤقتاً!"
    )

    client = TestClient(main.app)
    passed = 0
    total = 7

    try:
        # 83. اختبار مسار فحص الصحة /health
        res = client.get("/health")
        assert res.status_code == 200, f"Expected 200, got {res.status_code}"
        body = res.json()
        assert body.get("status") == "healthy"
        assert body.get("database") == "connected"
        assert isinstance(body.get("backups_count"), int) and body["backups_count"] >= 0
        passed += 1
        print("✅ [83/89] GET /health يعمل ويتحقق من اتصال قاعدة البيانات")

        # 84. منع تحميل النسخة الاحتياطية بدون تسجيل دخول
        res_no_auth = client.get("/admin/backup/download")
        assert res_no_auth.status_code == 401, f"Expected 401, got {res_no_auth.status_code}"
        passed += 1
        print("✅ [84/89] منع الوصول غير المصرح به للنسخة الاحتياطية (401)")

        # 85. منع الطالب من تحميل النسخة الاحتياطية (فحص الصلاحيات)
        temp_phone = f"010{uuid.uuid4().int % 100000000:08d}"
        created_by_test = False
        db = main.SessionLocal()
        try:
            existing = db.query(main.StudentDB).filter_by(phone=temp_phone).first()
            if not existing:
                db.add(main.StudentDB(
                    full_name="طالب اختبار 4D",
                    phone=temp_phone,
                    custom_code_hash=main.get_password_hash("123456"),
                    parent_phone="01000000000",
                    email=f"qa4d_{uuid.uuid4().hex[:8]}@test.local",
                    account_type="online",
                    grade="12",
                    is_approved=True,
                    avatar_path=""
                ))
                db.commit()
                created_by_test = True
            student_token = main.create_access_token({"sub": temp_phone, "role": "student", "grade": "12"})
            res_student = client.get(
                "/admin/backup/download",
                headers={"Authorization": f"Bearer {student_token}"}
            )
            assert res_student.status_code == 403, f"Expected 403, got {res_student.status_code}"
        finally:
            if created_by_test:
                db.query(main.StudentDB).filter_by(phone=temp_phone).delete()
                db.commit()
            db.close()
        passed += 1
        print("✅ [85/89] منع حساب الطالب من تحميل النسخة الاحتياطية (403)")

        # 86. تحميل النسخة الاحتياطية للأدمن والتحقق من سلامة ملف SQLite
        admin_token = main.create_access_token({"sub": "admin", "role": "admin"})
        res_admin = client.get(
            "/admin/backup/download",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert res_admin.status_code == 200, f"Expected 200, got {res_admin.status_code}"
        assert res_admin.content[:16] == b"SQLite format 3\x00", "Invalid SQLite file header"

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp_file:
            tmp_file.write(res_admin.content)
            tmp_db_path = tmp_file.name
        try:
            conn = sqlite3.connect(tmp_db_path)
            tables = {
                row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            conn.close()
            required_tables = {"students", "lectures", "quizzes", "subjects", "grades"}
            assert required_tables.issubset(tables), f"Missing tables in backup: {required_tables - tables}"
        finally:
            if os.path.exists(tmp_db_path):
                os.remove(tmp_db_path)
        passed += 1
        print("✅ [86/89] تحميل النسخة الاحتياطية للأدمن والتحقق من سلامة جداول SQLite")

        # 87. اختبار التدوير التلقائي للنسخ الاحتياطية (بحد أقصى 7 ملفات)
        try:
            for _ in range(9):
                main.create_sqlite_backup(prefix="testrot")
            all_backups = [
                fn for fn in os.listdir(main.BACKUPS_DIR)
                if fn.endswith(".db") and os.path.isfile(os.path.join(main.BACKUPS_DIR, fn))
            ]
            assert len(all_backups) <= main.MAX_BACKUP_FILES, f"Expected <= 7 backups, found {len(all_backups)}"
        finally:
            for fn in os.listdir(main.BACKUPS_DIR):
                if fn.startswith("albahlas_backup_testrot_"):
                    try:
                        os.remove(os.path.join(main.BACKUPS_DIR, fn))
                    except OSError:
                        pass
        passed += 1
        print("✅ [87/89] التدوير التلقائي للنسخ الاحتياطية يحافظ على 7 نسخ كحد أقصى")

        # 88. اختبار عدم تكرار النسخة الاحتياطية اليومية لنفس اليوم
        today_tag = datetime.now(timezone.utc).strftime("%Y%m%d")
        main.ensure_daily_backup()
        main.ensure_daily_backup()
        daily_today = [
            fn for fn in os.listdir(main.BACKUPS_DIR)
            if fn.startswith(f"albahlas_backup_daily_{today_tag}") and fn.endswith(".db")
        ]
        assert len(daily_today) == 1, f"Expected exactly 1 daily backup for today, found {len(daily_today)}"
        passed += 1
        print("✅ [88/89] جدولة النسخ اليومي تعمل مرة واحدة يومياً دون تكرار")

        # 89. التحقق من مسارات DATA_DIR وإعدادات CORS
        assert os.path.abspath(main.DB_PATH).startswith(os.path.abspath(main.DATA_DIR))
        assert os.path.abspath(main.UPLOADS_DIR).startswith(os.path.abspath(main.DATA_DIR))
        assert os.path.abspath(main.BACKUPS_DIR).startswith(os.path.abspath(main.DATA_DIR))

        cors_ok = client.options(
            "/health",
            headers={
                "Origin": "http://localhost:8000",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert cors_ok.headers.get("access-control-allow-origin") == "http://localhost:8000"

        cors_blocked = client.options(
            "/health",
            headers={
                "Origin": "https://untrusted-origin.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in cors_blocked.headers
        passed += 1
        print("✅ [89/89] مسارات التخزين الدائم DATA_DIR وسياسة CORS تعمل بدقة")

        print(f"\n🎉 اكتملت اختبارات المرحلة 4D بنجاح في بيئة معزولة: {passed}/{total}")
        return passed, total
    finally:
        try:
            main.engine.dispose()
        except Exception:
            pass
        shutil.rmtree(_ISOLATED_DATA_DIR, ignore_errors=True)


def test_sec03_scoped_file_tokens():
    import time
    from jose import jwt

    client = TestClient(main.app)
    os.makedirs(main.UPLOADS_DIR, exist_ok=True)
    file_a = "_test_sec03_a.txt"
    file_b = "_test_sec03_b.txt"
    path_a = os.path.join(main.UPLOADS_DIR, file_a)
    path_b = os.path.join(main.UPLOADS_DIR, file_b)

    try:
        with open(path_a, "w", encoding="utf-8") as f:
            f.write("content_a")
        with open(path_b, "w", encoding="utf-8") as f:
            f.write("content_b")

        tok_a = main.create_file_access_token(
            file_a, phone="admin", role="admin", tv=main.ADMIN_TOKEN_VERSION
        )

        # 1. التوكن يفتح الملف المخصص ليه فقط (200)
        r_ok = client.get(f"/secure_file/{file_a}?token={tok_a}")
        assert r_ok.status_code == 200 and r_ok.text == "content_a", f"Expected 200, got {r_ok.status_code}"

        # 2. نفس التوكن يترفض لو اتجرب على ملف تاني (403)
        r_other = client.get(f"/secure_file/{file_b}?token={tok_a}")
        assert r_other.status_code == 403, f"Expected 403 on cross-file token, got {r_other.status_code}"

        # 3. التوكن منتهي الصلاحية يترفض فوراً (401)
        expired_tok = jwt.encode(
            {
                "sub": "admin",
                "role": "admin",
                "purpose": "file_access",
                "fn": file_a,
                "tv": main.ADMIN_TOKEN_VERSION,
                "iat": int(time.time()) - 3600,
                "exp": int(time.time()) - 10,
            },
            main.SECRET_KEY,
            algorithm=main.ALGORITHM,
        )
        r_exp = client.get(f"/secure_file/{file_a}?token={expired_tok}")
        assert r_exp.status_code == 401, f"Expected 401 on expired file token, got {r_exp.status_code}"

        # 4. توكن الملف ما يشتغلش كتوكين دخول على endpoints الـ API (401)
        r_api = client.get("/student/profile", headers={"Authorization": f"Bearer {tok_a}"})
        assert r_api.status_code == 401, f"Expected 401 when using file token as Bearer auth, got {r_api.status_code}"

        print("✅ [SEC-03] توكن الملفات قصير العمر: يفتح ملفه فقط، يترفض على غيره وبعد الانتهاء ومع الـ API")
    finally:
        for p in (path_a, path_b):
            if os.path.exists(p):
                os.remove(p)


def test_audit_v2_remediation():
    os.makedirs(main.DATA_DIR, exist_ok=True)
    os.makedirs(main.UPLOADS_DIR, exist_ok=True)
    main.Base.metadata.create_all(bind=main.engine)
    client = TestClient(main.app)


    # 1. SEC-03: التحقق من ترويسة Referrer-Policy: strict-origin-when-cross-origin
    r_health = client.get("/health")
    assert r_health.headers.get("referrer-policy") == "strict-origin-when-cross-origin", "Missing Referrer-Policy: strict-origin-when-cross-origin"
    print("✅ [SEC-03-HDR] ترويسة Referrer-Policy: strict-origin-when-cross-origin مفعّلة")

    # 2. SEC-01: رفض كلمة مرور أقل من 6 أحرف في التسجيل وتغيير الباسورد
    short_phone = f"011{uuid.uuid4().int % 100000000:08d}"
    r_reg_short = client.post(
        "/register/",
        json={
            "full_name": "طالب اختبار باسورد قصير",
            "phone": short_phone,
            "custom_code": "1234",
            "parent_phone": "01000000000",
            "account_type": "online",
            "grade": "12",
        },
    )
    assert r_reg_short.status_code == 400, f"Expected 400 for 4-char password, got {r_reg_short.status_code}"
    print("✅ [SEC-01] رفض كلمات المرور الأقل من 6 أحرف في التسجيل (400)")

    # 3. AUTH-01: إبطال توكن الطالب فوراً بعد تغيير الباسورد المباشر وبعد حل طلب الاستعادة
    st_phone = f"012{uuid.uuid4().int % 100000000:08d}"
    db = main.SessionLocal()
    try:
        st = main.StudentDB(
            full_name="طالب اختبار إبطال الجلسة",
            phone=st_phone,
            custom_code_hash=main.get_password_hash("Pass1234"),
            parent_phone="01000000000",
            email=f"auth01_{uuid.uuid4().hex[:6]}@test.local",
            account_type="online",
            grade="12",
            is_approved=True,
            avatar_path="",
        )
        db.add(st)
        db.commit()
        db.refresh(st)
        st_id = st.id
    finally:
        db.close()

    try:
        # تسجيل دخول وأخذ توكن 1
        r_login1 = client.post("/login/", json={"phone": st_phone, "custom_code": "Pass1234"})
        assert r_login1.status_code == 200
        tok1 = r_login1.json()["access_token"]

        # تغيير مباشر -> التوكن القديم (tok1) لازم يترفض بـ 401
        r_chg = client.post(
            "/auth/change_password_direct",
            json={"phone": st_phone, "old_password": "Pass1234", "new_password": "NewPass567"},
        )
        assert r_chg.status_code == 200, f"Direct change failed: {r_chg.text}"
        r_old_tok1 = client.get("/student/profile", headers={"Authorization": f"Bearer {tok1}"})
        assert r_old_tok1.status_code == 401, f"Expected 401 for invalidated token after direct change, got {r_old_tok1.status_code}"

        # تسجيل دخول وأخذ توكن 2 ثم حل طلب استعادة من الإدارة -> التوكن 2 لازم يترفض بـ 401
        r_login2 = client.post("/login/", json={"phone": st_phone, "custom_code": "NewPass567"})
        assert r_login2.status_code == 200
        tok2 = r_login2.json()["access_token"]

        client.post("/auth/forgot_password_request", json={"phone": st_phone})
        admin_tok = main.create_access_token({"sub": "admin", "role": "admin"})
        reqs = client.get(
            "/admin/password_reset_requests",
            headers={"Authorization": f"Bearer {admin_tok}"},
        ).json()
        req_id = next(r["id"] for r in reqs if r["student_id"] == st_id)
        r_res = client.post(
            f"/admin/password_reset_requests/{req_id}/resolve",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"student_id": st_id, "new_password": "ResetPass890"},
        )
        assert r_res.status_code == 200
        r_old_tok2 = client.get("/student/profile", headers={"Authorization": f"Bearer {tok2}"})
        assert r_old_tok2.status_code == 401, f"Expected 401 for invalidated token after reset resolve, got {r_old_tok2.status_code}"
        print("✅ [AUTH-01] إبطال توكن الطالب فوراً في مسار التغيير المباشر ومسار الاستعادة (401)")

        # 4. FILE-01: رفض صورة PNG صفرية مزيفة وقبول صورة صالحة
        r_login3 = client.post("/login/", json={"phone": st_phone, "custom_code": "ResetPass890"})
        tok3 = r_login3.json()["access_token"]

        fake_png = b"\x89PNG\r\n\x1a\n" + (b"\x00" * 64)
        r_fake_img = client.post(
            "/student/avatar",
            headers={"Authorization": f"Bearer {tok3}"},
            files={"file": ("fake.png", fake_png, "image/png")},
        )
        assert r_fake_img.status_code == 400, f"Expected 400 for zero-filled fake PNG, got {r_fake_img.status_code}"
        print("✅ [FILE-01] رفض ملفات الصور المزيفة ذات البيانات الصفرية (400)")
    finally:
        db = main.SessionLocal()
        try:
            db.query(main.PasswordResetRequestDB).filter_by(phone=st_phone).delete()
            db.query(main.StudentDB).filter_by(phone=st_phone).delete()
            db.commit()
        finally:
            db.close()

    # 5. SEC-02: رفض توكن إدارة قديم بدون tv أو برقم tv قديم
    legacy_admin_tok = main.jwt.encode(
        {"sub": "admin", "role": "admin", "exp": 4102444800},
        main.SECRET_KEY,
        algorithm=main.ALGORITHM,
    )
    r_leg = client.get("/admin/password_reset_requests", headers={"Authorization": f"Bearer {legacy_admin_tok}"})
    assert r_leg.status_code == 401, f"Expected 401 for legacy admin token without tv, got {r_leg.status_code}"
    print("✅ [SEC-02] رفض توكن الإدارة القديم أو غير المقيد برقم إصدار tv (401)")


if __name__ == "__main__":
    try:
        run_phase_4d_tests()
        test_sec03_scoped_file_tokens()
        test_audit_v2_remediation()
    finally:
        shutil.rmtree(_ISOLATED_DATA_DIR, ignore_errors=True)