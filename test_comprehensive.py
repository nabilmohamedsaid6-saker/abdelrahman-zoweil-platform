#!/usr/bin/env python3
"""
اختبار شامل متكامل لمنصة أستاذ عبد الرحمن زويل (تغطية كل الميزات الجديدة + الأمان + التزامن + التوافق)
====================================================================================================
يعمل بالكامل داخل مجلد مؤقت معزول (WORK) ولا يلمس albahlas_lms.db أو uploads أو .env الحقيقية.
"""
import base64
import io
import itertools
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import time
import warnings
import zlib
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

APP_DIR = os.path.dirname(os.path.abspath(__file__))
WORK = tempfile.mkdtemp(prefix="lms_comp_")
for fname in ("main.py", "index.html", "admin.html", "student.html", "requirements.txt"):
    src = os.path.join(APP_DIR, fname)
    if os.path.exists(src):
        shutil.copy(src, os.path.join(WORK, fname))

os.environ["SECRET_KEY"] = "comp-test-secret-key-0123456789-abcdef-xyz"
os.environ["ADMIN_USERNAME"] = "compadmin"
os.environ["ADMIN_PASSWORD"] = "CompAdminPass#2026"
os.environ["DATA_DIR"] = WORK
os.environ.pop("GEMINI_API_KEY", None)

os.chdir(WORK)
sys.path.insert(0, WORK)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

warnings.filterwarnings("ignore")

import main  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfWriter  # noqa: E402

client = TestClient(main.app, raise_server_exceptions=False)

CHECKS = []
SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def check(cid, sev, title):
    def deco(fn):
        CHECKS.append((cid, sev, title, fn))
        return fn
    return deco


class Fail(AssertionError):
    pass


def expect(cond, msg=""):
    if not cond:
        raise Fail(msg)


_phone_seq = itertools.count(50000)


def new_phone(prefix="010"):
    return f"{prefix}{next(_phone_seq):08d}"


_admin_cache = {}


def admin_h():
    if "tok" not in _admin_cache:
        r = client.post(
            "/admin/login",
            data={"username": "compadmin", "password": "CompAdminPass#2026"},
        )
        assert r.status_code == 200, r.text
        _admin_cache["tok"] = r.json()["access_token"]
    return {"Authorization": "Bearer " + _admin_cache["tok"]}


def H(tok):
    return {"Authorization": "Bearer " + tok}


def make_valid_png(width=2, height=2):
    def chunk(ctype, data):
        c = ctype + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + (b"\xff\x00\x00" * width) for _ in range(height))
    idat = zlib.compress(raw)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def make_pdf_bytes(num_pages=1, encrypt_password=None):
    writer = PdfWriter()
    for _ in range(num_pages):
        writer.add_blank_page(width=200, height=200)
    if encrypt_password:
        writer.encrypt(encrypt_password)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def create_student(grade="12", code="Pass1234", account_type="online", approved=True, name="طالب اختبار شامل"):
    phone = new_phone()
    r = client.post(
        "/register/",
        json={
            "full_name": name,
            "phone": phone,
            "custom_code": code,
            "parent_phone": "01099998888",
            "email": f"{phone}@test.local",
            "account_type": account_type,
            "grade": grade,
        },
    )
    assert r.status_code == 200, r.text
    sts = client.get("/students/", headers=admin_h()).json()
    sid = next(s["id"] for s in sts if s["phone"] == phone)
    tok = None
    if approved:
        assert client.post(f"/approve/{sid}", headers=admin_h()).status_code == 200
        lr = client.post("/login/", json={"phone": phone, "custom_code": code})
        assert lr.status_code == 200, lr.text
        tok = lr.json()["access_token"]
    return {"id": sid, "phone": phone, "token": tok, "code": code, "grade": grade}


def create_lecture(title="محاضرة شاملة", grade="12", price=100, item_type="video",
                   url="https://www.youtube.com/embed/chem123", status="published",
                   subject_id=None, unit_name="الباب الأول", file_tuple=None):
    data = {
        "title": title,
        "description": "وصف اختباري",
        "price": str(price),
        "item_type": item_type,
        "grade": grade,
        "unit_name": unit_name,
        "status": status,
        "video_url": url,
    }
    if subject_id is not None:
        data["subject_id"] = str(subject_id)
    r = client.post("/add_lecture/", data=data, files=({"file": file_tuple} if file_tuple else None), headers=admin_h())
    assert r.status_code == 200, r.text
    return r.json()["lecture_id"]


def read_src(name):
    with open(os.path.join(APP_DIR, name), encoding="utf-8", errors="ignore") as f:
        return f.read()


PAGES = {f: read_src(f) for f in ("index.html", "admin.html", "student.html")}


class FakeResp:
    def __init__(self, status_code=200, json_data=None, headers=None, text=""):
        self.status_code = status_code
        self._json = json_data if json_data is not None else {}
        self.headers = headers or {}
        self.text = text

    @property
    def ok(self):
        return 200 <= self.status_code < 300

    def json(self):
        return self._json


# ======================================================================
# 1) استيراد بنك الأسئلة من PDF عبر Gemini (PDF-01 .. PDF-10)
# ======================================================================
@check("PDF-01", "High", "رفض استيراد PDF بدون صلاحية إدارة (401 بدون توكن / 403 لطالب)")
def _():
    pdf = make_pdf_bytes(1)
    r1 = client.post(
        "/admin/questions-bank/import-pdf",
        data={"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5"},
        files={"file": ("t.pdf", pdf, "application/pdf")},
    )
    expect(r1.status_code == 401, f"expected 401, got {r1.status_code}")
    s = create_student()
    r2 = client.post(
        "/admin/questions-bank/import-pdf",
        headers=H(s["token"]),
        data={"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5"},
        files={"file": ("t.pdf", pdf, "application/pdf")},
    )
    expect(r2.status_code == 403, f"expected 403, got {r2.status_code}")


@check("PDF-02", "Medium", "إرجاع 503 واضح عند غياب GEMINI_API_KEY")
def _():
    pdf = make_pdf_bytes(1)
    old = main.GEMINI_API_KEY
    main.GEMINI_API_KEY = ""
    try:
        r = client.post(
            "/admin/questions-bank/import-pdf",
            headers=admin_h(),
            data={"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5"},
            files={"file": ("t.pdf", pdf, "application/pdf")},
        )
        expect(r.status_code == 503, f"expected 503, got {r.status_code}: {r.text}")
    finally:
        main.GEMINI_API_KEY = old


@check("PDF-03", "High", "التحقق من مدخلات استيراد PDF: الامتداد / البصمة السحرية / PDF مشفر / نوع الأسئلة / الحد الأقصى / نطاق الصفحات")
def _():
    old = main.GEMINI_API_KEY
    main.GEMINI_API_KEY = "dummy-key"
    try:
        valid_pdf = make_pdf_bytes(3)
        enc_pdf = make_pdf_bytes(2, encrypt_password="123")
        cases = [
            ("wrong_ext", ("bad.txt", b"%PDF-1.4", "text/plain"), {"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5"}, 400),
            ("fake_magic", ("bad.pdf", b"NOT_A_PDF_AT_ALL", "application/pdf"), {"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5"}, 400),
            ("encrypted", ("enc.pdf", enc_pdf, "application/pdf"), {"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5"}, 400),
            ("bad_mode", ("ok.pdf", valid_pdf, "application/pdf"), {"grade_id": "12", "mode": "invalid", "question_type": "mcq", "max_questions": "5"}, 400),
            ("bad_qtype", ("ok.pdf", valid_pdf, "application/pdf"), {"grade_id": "12", "mode": "extract_bank", "question_type": "tf", "max_questions": "5"}, 400),
            ("max_q_31", ("ok.pdf", valid_pdf, "application/pdf"), {"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "31"}, 400),
            ("page_gt_total", ("ok.pdf", valid_pdf, "application/pdf"), {"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5", "page_from": "1", "page_to": "5"}, 400),
            ("page_from_gt_to", ("ok.pdf", valid_pdf, "application/pdf"), {"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5", "page_from": "3", "page_to": "1"}, 400),
        ]
        bad = []
        for label, f_tup, d, exp_code in cases:
            r = client.post("/admin/questions-bank/import-pdf", headers=admin_h(), data=d, files={"file": f_tup})
            if r.status_code != exp_code:
                bad.append(f"{label}->{r.status_code}")

        # >10 صفحات في دفعة واحدة
        big_pages_pdf = make_pdf_bytes(12)
        r_span = client.post(
            "/admin/questions-bank/import-pdf",
            headers=admin_h(),
            data={"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5", "page_from": "1", "page_to": "11"},
            files={"file": ("12p.pdf", big_pages_pdf, "application/pdf")},
        )
        if r_span.status_code != 400:
            bad.append(f"span_11->{r_span.status_code}")
        expect(not bad, f"فشل التحقق في الحالات: {bad}")
    finally:
        main.GEMINI_API_KEY = old


@check("PDF-04", "Medium", "رفض ملف PDF أكبر من 30MB بـ HTTP 413")
def _():
    old = main.GEMINI_API_KEY
    main.GEMINI_API_KEY = "dummy-key"
    try:
        huge = b"%PDF-1.4\n" + (b"0" * (31 * 1024 * 1024))
        r = client.post(
            "/admin/questions-bank/import-pdf",
            headers=admin_h(),
            data={"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5"},
            files={"file": ("huge.pdf", huge, "application/pdf")},
        )
        expect(r.status_code == 413, f"expected 413, got {r.status_code}")
    finally:
        main.GEMINI_API_KEY = old


@check("PDF-05", "High", "استيراد PDF ناجح مع قص الصفحات (>10 صفحات) ومحاكاة PROCESSING -> ACTIVE وتنظيف ملف Gemini")
def _():
    old = main.GEMINI_API_KEY
    main.GEMINI_API_KEY = "dummy-key"
    pdf_14 = make_pdf_bytes(14)
    calls = {"delete": 0, "poll": 0}

    def fake_post(url, **kwargs):
        if "/upload/v1beta/files" in url:
            return FakeResp(200, {}, headers={"x-goog-upload-url": "https://upload.example/resumable/1"})
        if "generateContent" in url:
            payload = {
                "total_pages": 14,
                "questions": [
                    {
                        "question_text": "ما صيغة حمض الكبريتيك $H_2SO_4$؟",
                        "question_type": "mcq",
                        "options": ["HCl", "H2SO4", "HNO3", "NaOH"],
                        "correct_answer": "B",
                        "explanation": "الاختيار الثاني يمثل الصيغة الصحيحة.",
                        "topic": "التحليل الكيميائي",
                    },
                    {
                        "question_text": "اشرح دور القنطرة الملحية",
                        "question_type": "essay",
                        "options": [],
                        "correct_answer": "إكمال الدائرة ومنع تراكم الأيونات",
                        "explanation": "تحافظ على التعادل الكهربائي.",
                        "topic": "الكيمياء الكهربية",
                    },
                ],
            }
            return FakeResp(200, {"candidates": [{"content": {"parts": [{"text": f"```json\n{json.dumps(payload, ensure_ascii=False)}\n```"}]}}]})
        return FakeResp(404)

    def fake_put(url, **kwargs):
        return FakeResp(200, {"file": {"name": "files/test123", "uri": "https://generativelanguage.googleapis.com/v1beta/files/test123", "state": "PROCESSING"}})

    def fake_get(url, **kwargs):
        calls["poll"] += 1
        return FakeResp(200, {"file": {"name": "files/test123", "uri": "https://generativelanguage.googleapis.com/v1beta/files/test123", "state": "ACTIVE"}})

    def fake_delete(url, **kwargs):
        calls["delete"] += 1
        return FakeResp(200, {})

    try:
        with patch.object(main.requests, "post", side_effect=fake_post), \
             patch.object(main.requests, "put", side_effect=fake_put), \
             patch.object(main.requests, "get", side_effect=fake_get), \
             patch.object(main.requests, "delete", side_effect=fake_delete), \
             patch.object(main.time, "sleep", return_value=None):
            r = client.post(
                "/admin/questions-bank/import-pdf",
                headers=admin_h(),
                data={"grade_id": "12", "mode": "extract_problems", "question_type": "mixed", "max_questions": "10", "topic": "التحليل"},
                files={"file": ("chem14.pdf", pdf_14, "application/pdf")},
            )
        expect(r.status_code == 200, r.text)
        body = r.json()
        expect(body["total_pages"] == 14 and body["page_from"] == 1 and body["page_to"] == 10, str(body))
        expect(body["default_page_range_applied"] is True and bool(body["warning"]), str(body))
        expect(len(body["questions"]) == 2, str(body))
        expect(body["questions"][0]["correct_answer"] == "H2SO4", f"letter B match failed: {body['questions'][0]}")
        expect(body["questions"][1]["options"] == [], str(body["questions"][1]))
        expect(calls["poll"] >= 1 and calls["delete"] == 1, f"poll={calls['poll']} delete={calls['delete']}")
    finally:
        main.GEMINI_API_KEY = old


@check("PDF-06", "Medium", "تنظيف ملف Gemini تلقائياً حتى لو فشل استخراج الأسئلة (finally cleanup)")
def _():
    old = main.GEMINI_API_KEY
    main.GEMINI_API_KEY = "dummy-key"
    pdf_2 = make_pdf_bytes(2)
    deleted = []

    def fake_post(url, **kwargs):
        if "/upload/v1beta/files" in url:
            return FakeResp(200, {}, headers={"x-goog-upload-url": "https://upload.example/r2"})
        return FakeResp(500, {}, text="upstream failure")

    def fake_put(url, **kwargs):
        return FakeResp(200, {"file": {"name": "files/cleanup99", "uri": "https://g/files/cleanup99", "state": "ACTIVE"}})

    def fake_delete(url, **kwargs):
        deleted.append(url)
        return FakeResp(200, {})

    try:
        with patch.object(main.requests, "post", side_effect=fake_post), \
             patch.object(main.requests, "put", side_effect=fake_put), \
             patch.object(main.requests, "delete", side_effect=fake_delete):
            r = client.post(
                "/admin/questions-bank/import-pdf",
                headers=admin_h(),
                data={"grade_id": "12", "mode": "extract_bank", "question_type": "mcq", "max_questions": "5", "page_from": "1", "page_to": "2"},
                files={"file": ("p2.pdf", pdf_2, "application/pdf")},
            )
        expect(r.status_code == 502, f"expected 502, got {r.status_code}")
        expect(len(deleted) == 1 and "files/cleanup99" in deleted[0], f"deleted={deleted}")
    finally:
        main.GEMINI_API_KEY = old


@check("PDF-07", "High", "حفظ دفعة الأسئلة /admin/questions-bank/bulk-save والتحقق من الأخطاء وحفظها في البنك")
def _():
    # رفض دفعة فارغة أو إجابة غير متطابقة
    r_empty = client.post("/admin/questions-bank/bulk-save", headers=admin_h(), json={"grade_id": "12", "questions": []})
    expect(r_empty.status_code == 400)
    r_mismatch = client.post(
        "/admin/questions-bank/bulk-save",
        headers=admin_h(),
        json={
            "grade_id": "12",
            "questions": [{
                "question_text": "سؤال غير متطابق",
                "question_type": "mcq",
                "options": ["أ", "ب", "ج", "د"],
                "correct_option": 1,
                "correct_answer": "ب",
            }],
        },
    )
    expect(r_mismatch.status_code == 400, f"expected 400 on mismatch, got {r_mismatch.status_code}")

    # حفظ دفعة سليمة MCQ + Essay
    r_ok = client.post(
        "/admin/questions-bank/bulk-save",
        headers=admin_h(),
        json={
            "grade_id": "11",
            "questions": [
                {
                    "question_text": "سؤال مستورد 11 MCQ",
                    "question_type": "mcq",
                    "options": ["1", "2", "3", "4"],
                    "correct_option": 3,
                    "correct_answer": "3",
                    "explanation": "تفسير 11",
                    "topic": "الروابط الكيميائية",
                },
                {
                    "question_text": "سؤال مستورد 11 مقالي",
                    "question_type": "essay",
                    "options": [],
                    "correct_answer": "إجابة نموذجية 11",
                    "explanation": "تفسير مقالي",
                    "topic": "الروابط الكيميائية",
                },
            ],
        },
    )
    expect(r_ok.status_code == 200 and r_ok.json()["count"] == 2, r_ok.text)
    bank = client.get("/question_bank/?grade=11&search=الروابط", headers=admin_h()).json()
    expect(len(bank) >= 2 and any(b["question_type"] == "essay" and b["model_answer"] == "إجابة نموذجية 11" for b in bank), str(bank))


# ======================================================================
# 2) بنك الأسئلة وتصحيح المقالي والامتحانات والاختبار العلاجي (QZ2-01 .. QZ2-07)
# ======================================================================
@check("QZ2-01", "High", "دورة التقييم الكاملة لأنواع الأسئلة (MCQ + صح/خطأ + مقالي) -> تصحيح يدوي -> إشعار -> إعادة محاولة")
def _():
    s = create_student(grade="12")
    qid = client.post(
        "/add_quiz_draft/",
        headers=admin_h(),
        json={"title": "امتحان شامل مقالي", "duration_minutes": 15, "grade": "12", "pass_mark": 60, "shuffle_questions": True},
    ).json()["quiz_id"]

    client.post("/add_single_question/", headers=admin_h(), data={
        "quiz_id": qid, "question_type": "mcq", "question_text": "س1", "option_1": "أ", "option_2": "ب", "option_3": "ج", "option_4": "د", "correct_option": 2, "marks": 2
    })
    client.post("/add_single_question/", headers=admin_h(), data={
        "quiz_id": qid, "question_type": "true_false", "question_text": "س2 صح أم خطأ", "correct_option": 1, "marks": 1
    })
    client.post("/add_single_question/", headers=admin_h(), data={
        "quiz_id": qid, "question_type": "essay", "question_text": "س3 مقالي", "model_answer": "النموذج", "marks": 5
    })
    expect(client.post(f"/publish_quiz/{qid}", headers=admin_h()).status_code == 200)

    qs = client.get(f"/quiz_questions/{qid}", headers=H(s["token"])).json()
    expect(len(qs) == 3, str(qs))
    ans = {}
    essay_ans = {}
    for q in qs:
        if q["question_type"] == "essay":
            essay_ans[str(q["id"])] = "إجابة الطالب المقالية"
        elif q["question_type"] == "true_false":
            ans[str(q["id"])] = 1
        else:
            ans[str(q["id"])] = 1  # غلط عمداً لتسجيل خطأ في سجل الأخطاء

    r_sub = client.post("/submit_quiz/", headers=H(s["token"]), json={"quiz_id": qid, "answers": ans, "essay_answers": essay_ans})
    expect(r_sub.status_code == 200 and "قيد تصحيح المقالي" in r_sub.json()["score"], r_sub.text)

    # تصحيح المقالي من الإدارة
    admin_grades = client.get("/admin/grades/?grade=12", headers=admin_h()).json()
    gr = next(g for g in admin_grades if g["student_phone"] == s["phone"] and g["quiz_id"] == qid)
    expect(gr["needs_grading"] is True)
    r_grade = client.post(f"/grade_essay/{gr['id']}", headers=admin_h(), json={"final_score": "7 من 8 (88%)", "teacher_note": "أحسنت"})
    expect(r_grade.status_code == 200)

    notifs = client.get("/student/notifications", headers=H(s["token"])).json()["items"]
    expect(any("تم تصحيح سؤالك المقالي" in n["title"] for n in notifs), str(notifs))

    # فحص سجل الأخطاء وإتقان الوحدة والاختبار العلاجي
    mistakes = client.get("/student/mistakes/", headers=H(s["token"])).json()
    expect(len(mistakes) >= 1 and mistakes[0]["question"] == "س1", str(mistakes))
    mastery = client.get("/student/unit_mastery", headers=H(s["token"])).json()
    expect(len(mastery) >= 1, str(mastery))

    r_rem = client.post("/student/remedial_quiz/", headers=H(s["token"]))
    expect(r_rem.status_code == 200 and "quiz_id" in r_rem.json(), r_rem.text)

    # إعادة فتح المحاولة للطالب
    expect(client.post(f"/reset_grade/{gr['id']}", headers=admin_h()).status_code == 200)
    expect(client.post(f"/submit_quiz/", headers=H(s["token"]), json={"quiz_id": qid, "answers": ans, "essay_answers": essay_ans}).status_code == 200)


@check("QZ2-02", "High", "استعادة إجابات الاختيار والمقالي + منع الحفظ بعد التسليم وانتهاء الوقت")
def _():
    s = create_student(grade="12")
    qid = client.post("/add_quiz_draft/", headers=admin_h(), json={"title": "امتحان مؤقت", "duration_minutes": 1, "grade": "12"}).json()["quiz_id"]
    client.post("/add_single_question/", headers=admin_h(), data={
        "quiz_id": qid, "question_text": "سؤال توقيت", "option_1": "أ", "option_2": "ب", "option_3": "ج", "option_4": "د", "correct_option": 2
    })
    client.post("/add_single_question/", headers=admin_h(), data={
        "quiz_id": qid, "question_type": "essay", "question_text": "سؤال مقالي", "model_answer": "الإجابة النموذجية", "marks": 2
    })
    client.post(f"/publish_quiz/{qid}", headers=admin_h())

    r_start = client.post(f"/start_quiz/{qid}", headers=H(s["token"]))
    expect(r_start.status_code == 200)
    qs = client.get(f"/quiz_questions/{qid}", headers=H(s["token"])).json()
    q_id_str = str(next(q["id"] for q in qs if q["question_type"] != "essay"))
    essay_id_str = str(next(q["id"] for q in qs if q["question_type"] == "essay"))

    essay_text = "إجابة مقالية محفوظة"
    r_auto = client.post(f"/autosave_quiz/{qid}", headers=H(s["token"]), json={
        "answers": {q_id_str: 2},
        "essay_answers": {essay_id_str: essay_text},
    })
    expect(r_auto.status_code == 200)
    r_start2 = client.post(f"/start_quiz/{qid}", headers=H(s["token"]))
    expect(r_start2.json()["draft_answers"]["answers"].get(q_id_str) == 2, str(r_start2.json()))
    expect(r_start2.json()["draft_answers"]["essay_answers"].get(essay_id_str) == essay_text, str(r_start2.json()))

    # محاكاة انتهاء الوقت (+200 ثانية)
    with main.SessionLocal() as db:
        att = db.query(main.QuizAttemptDB).filter_by(student_phone=s["phone"], quiz_id=qid).first()
        att.started_at = int(time.time()) - 200
        db.commit()
    r_late = client.post("/submit_quiz/", headers=H(s["token"]), json={"quiz_id": qid, "answers": {q_id_str: 2}})
    expect(r_late.status_code == 400 and "انتهى الوقت" in r_late.json()["detail"], r_late.text)

    with main.SessionLocal() as db:
        att = db.query(main.QuizAttemptDB).filter_by(student_phone=s["phone"], quiz_id=qid).first()
        att.started_at = int(time.time())
        db.commit()
    r_submit = client.post("/submit_quiz/", headers=H(s["token"]), json={
        "quiz_id": qid,
        "answers": {q_id_str: 2},
        "essay_answers": {essay_id_str: essay_text},
    })
    expect(r_submit.status_code == 200, r_submit.text)
    r_auto_after_submit = client.post(f"/autosave_quiz/{qid}", headers=H(s["token"]), json={
        "answers": {q_id_str: 1},
        "essay_answers": {essay_id_str: "إجابة متأخرة"},
    })
    expect(r_auto_after_submit.status_code == 400, r_auto_after_submit.text)


@check("QZ2-03", "Medium", "البحث والفلترة في بنك الأسئلة (/question_bank/) وحذف سؤال + توليد اختبار من البنك")
def _():
    r_add = client.post(
        "/question_bank/",
        headers=admin_h(),
        json={
            "grade": "10",
            "unit_name": "النانو تكنولوجي",
            "difficulty": "hard",
            "question_type": "mcq",
            "question_text": "ما وحدة قياس النانومتر؟",
            "option_1": "10^-9 م",
            "option_2": "10^-6 م",
            "option_3": "10^-3 م",
            "option_4": "10^-12 م",
            "correct_option": 1,
        },
    )
    expect(r_add.status_code == 200)
    items = client.get("/question_bank/?grade=10&difficulty=hard&search=النانو", headers=admin_h()).json()
    expect(len(items) >= 1)
    r_gen = client.post(
        "/generate_local_ai_quiz/",
        headers=admin_h(),
        json={"topic": "النانو", "num_questions": 2, "duration_minutes": 10, "grade": "10", "difficulty": "hard"},
    )
    expect(r_gen.status_code == 200)
    expect(client.delete(f"/question_bank/{items[0]['id']}", headers=admin_h()).status_code == 200)


# ======================================================================
# 3) تعدد الصفوف والمواد والباقات والكتل والواجبات (LMS-01 .. LMS-06)
# ======================================================================
@check("LMS-01", "High", "عزل الصفوف الدراسية (10 vs 12): الطالب لا يرى ولا يصل لمحاضرات أو باقات أو امتحانات أو منتدى صف آخر")
def _():
    s10 = create_student(grade="10", name="طالب أولى")
    s12 = create_student(grade="12", name="طالب تالتة")
    lec12 = create_lecture(title="محاضرة تالتة فقط", grade="12", price=0)
    lec10 = create_lecture(title="محاضرة أولى فقط", grade="10", price=100)
    qz12 = client.post("/add_quiz_draft/", headers=admin_h(), json={"title": "امتحان تالتة فقط", "duration_minutes": 10, "grade": "12"}).json()["quiz_id"]
    client.post("/add_single_question/", headers=admin_h(), data={"quiz_id": qz12, "question_text": "س12", "option_1": "1", "option_2": "2", "option_3": "3", "option_4": "4", "correct_option": 1})
    client.post(f"/publish_quiz/{qz12}", headers=admin_h())

    lecs_for_10 = client.get("/student_lectures/", headers=H(s10["token"])).json()
    expect(all(l["id"] != lec12 for l in lecs_for_10), "طالب صف 10 شاف محاضرة صف 12")
    expect(client.get(f"/lectures/{lec12}/blocks", headers=H(s10["token"])).status_code == 403)
    expect(client.get(f"/quiz_questions/{qz12}", headers=H(s10["token"])).status_code == 403)
    expect(client.post("/submit_quiz/", headers=H(s10["token"]), json={"quiz_id": qz12, "answers": {}}).status_code == 403)
    expect(client.post("/instant_activate/", headers=admin_h(), json={"student_phone": s12["phone"], "lecture_id": lec10}).status_code == 400)


@check("LMS-02", "High", "الباقات المجمعة: إنشاء باقة -> توليد كود PKG -> تفعيل لطالب -> فتح كل محاضرات الباقة -> انتهاء الصلاحية")
def _():
    s = create_student(grade="12")
    l1 = create_lecture(title="باقة-1", grade="12", price=80)
    l2 = create_lecture(title="باقة-2", grade="12", price=90)
    rb = client.post("/bundles/", headers=admin_h(), json={"title": "باقة المراجعة", "price": 120, "grade": "12", "lecture_ids": [l1, l2]})
    expect(rb.status_code == 200, rb.text)
    bid = rb.json()["bundle_id"]

    rc = client.post("/bundles/generate_codes/", headers=admin_h(), json={"bundle_id": bid, "count": 1})
    expect(rc.status_code == 200)
    bcode = rc.json()["codes"][0]
    expect(bcode.startswith("PKG-"))

    r_red = client.post("/redeem_code/", headers=H(s["token"]), json={"code": bcode})
    expect(r_red.status_code == 200, r_red.text)

    lecs = client.get("/student_lectures/", headers=H(s["token"])).json()
    unlocked = {l["id"]: l["is_unlocked"] for l in lecs}
    expect(unlocked.get(l1) and unlocked.get(l2), str(unlocked))

    # اختبار السحب والإتاحة المؤقتة
    expect(client.post("/revoke_access/", headers=admin_h(), json={"student_phone": s["phone"], "lecture_id": l1}).status_code == 200)
    lecs_after = client.get("/student_lectures/", headers=H(s["token"])).json()
    expect(next(l for l in lecs_after if l["id"] == l1)["is_unlocked"] is False)

    # انتهاء الصلاحية
    client.post("/instant_activate/", headers=admin_h(), json={"student_phone": s["phone"], "lecture_id": l1, "duration_days": 1})
    with main.SessionLocal() as db:
        acc = db.query(main.LectureAccessDB).filter_by(student_phone=s["phone"], lecture_id=l1).first()
        acc.expires_at = int(time.time()) - 10
        db.commit()
    lecs_exp = client.get("/student_lectures/", headers=H(s["token"])).json()
    expect(next(l for l in lecs_exp if l["id"] == l1)["is_unlocked"] is False)


@check("LMS-03", "High", "منشئ المحاضرة المرن (Blocks): قواعد الفتح (after_prev / available_from) وإكمال المحاضرة تلقائياً")
def _():
    s = create_student(grade="12")
    lid = create_lecture(title="محاضرة بكتل", grade="12", price=0)
    b1 = client.post(f"/lectures/{lid}/blocks", headers=admin_h(), json={"block_type": "text", "title": "تمهيد", "content_ref": "مقدمة", "is_required": True, "unlock_rule": "immediate"}).json()["block_id"]
    b2 = client.post(f"/lectures/{lid}/blocks", headers=admin_h(), json={"block_type": "video", "title": "الشرح", "content_ref": "https://youtube.com/embed/abc", "is_required": True, "unlock_rule": "after_prev"}).json()["block_id"]
    b3 = client.post(f"/lectures/{lid}/blocks", headers=admin_h(), json={"block_type": "text", "title": "مؤجل", "content_ref": "لاحقاً", "is_required": False, "available_from": int(time.time()) + 3600}).json()["block_id"]

    blks = client.get(f"/lectures/{lid}/blocks", headers=H(s["token"])).json()
    expect(blks[0]["is_locked"] is False and blks[1]["is_locked"] is True and blks[2]["is_locked"] is True, str(blks))

    client.post(f"/lecture_blocks/{b1}/progress", headers=H(s["token"]), json={"is_completed": True})
    blks2 = client.get(f"/lectures/{lid}/blocks", headers=H(s["token"])).json()
    expect(blks2[1]["is_locked"] is False, "after_prev لم يُفتح بعد إكمال العنصر الأول")

    client.post(f"/lecture_blocks/{b2}/progress", headers=H(s["token"]), json={"is_completed": True})
    lecs = client.get("/student_lectures/", headers=H(s["token"])).json()
    expect(next(l for l in lecs if l["id"] == lid)["is_completed"] is True, "المحاضرة لم تُعلم كمكتملة بعد إكمال كل الكتل الإلزامية")


@check("LMS-04", "High", "الواجبات المرفوعة: تسليم ملف + عزل الملف عن طالب آخر + تصحيح الإدارة")
def _():
    s1 = create_student(grade="12", name="صاحب الواجب")
    s2 = create_student(grade="12", name="طالب متطفل")
    lid = create_lecture(title="محاضرة واجب", grade="12", price=0)
    blk_id = client.post(f"/lectures/{lid}/blocks", headers=admin_h(), json={"block_type": "assignment", "title": "واجب 1", "is_required": True}).json()["block_id"]

    png = make_valid_png()
    r_sub = client.post(
        f"/lecture_blocks/{blk_id}/submit_assignment",
        headers=H(s1["token"]),
        data={"text_answer": "حلي للواجب"},
        files={"file": ("sol.png", png, "image/png")},
    )
    expect(r_sub.status_code == 200, r_sub.text)

    my_asg = client.get("/student/assignments", headers=H(s1["token"])).json()
    expect(len(my_asg) == 1 and my_asg[0]["file_url"], str(my_asg))
    # التأكد من أن الطالب الآخر لا يستطيع فتح ملف واجب s1
    secure_path = my_asg[0]["file_url"].split("?", 1)[0]
    r_s2 = client.get(secure_path, headers=H(s2["token"]))
    expect(r_s2.status_code == 403, f"طالب آخر فتح ملف واجب زميله: {r_s2.status_code}")

    adm_list = client.get("/admin/assignments/?grade=12", headers=admin_h()).json()
    sub_row = next(x for x in adm_list if x["student_phone"] == s1["phone"])
    r_grade = client.post(f"/admin/assignments/{sub_row['id']}/grade", headers=admin_h(), json={"score": "10/10", "teacher_feedback": "ممتاز"})
    expect(r_grade.status_code == 200)


@check("LMS-05", "Medium", "حماية تصدير CSV من حقن المعادلات (=CMD / + / - / @) + حذف الطالب يمسح سجلاته وملفاته")
def _():
    s = create_student(grade="12", name="=CMD|' /C calc'!A0")
    png = make_valid_png()
    r_av = client.post("/student/avatar", headers=H(s["token"]), files={"file": ("av.png", png, "image/png")})
    expect(r_av.status_code == 200, r_av.text)
    av_filename = os.path.basename(r_av.json()["avatar_path"])
    av_disk = os.path.join(main.UPLOADS_DIR, av_filename)
    expect(os.path.isfile(av_disk))

    csv_resp = client.get("/admin/export/students.csv?grade=12", headers=admin_h())
    expect(csv_resp.status_code == 200)
    csv_txt = csv_resp.content.decode("utf-8-sig")
    expect("'=CMD" in csv_txt, f"CSV formula injection not neutralized: {csv_txt[:200]}")

    r_del = client.delete(f"/students/{s['id']}", headers=admin_h())
    expect(r_del.status_code == 200)
    expect(not os.path.exists(av_disk), "ملف صورة البروفايل ما اتمسحش من القرص بعد حذف الطالب")


@check("LMS-06", "Medium", "المساعد الذكي (/student/ai_tutor): الرد من المنهج المحلي وحد الاستخدام اليومي (15 طلب -> 429)")
def _():
    s = create_student(grade="12")
    create_lecture(title="تفاعلات الحديد والسبائك", grade="12", price=0)
    codes = []
    for i in range(16):
        r = client.post("/student/ai_tutor", headers=H(s["token"]), json={"question": f"اشرح تفاعلات الحديد رقم {i}"})
        codes.append(r.status_code)
        if i == 0:
            expect(r.status_code == 200 and r.json()["source"] == "local_curriculum" and "تفاعلات الحديد" in r.json()["answer"], r.text)
    expect(codes[:15] == [200] * 15 and codes[15] == 429, f"ai_tutor limit unexpected: {codes}")


# ======================================================================
# 4) التزامن وسباق البيانات والأخطاء المعمارية وتوافق الفرونت مع الباكند (BUG-01 .. BUG-08)
# ======================================================================
@check("BUG-01", "Critical", "منع سباق التفعيل المتزامن لنفس كود السنتر (Race Condition في /redeem_code/)")
def _():
    lid = create_lecture(title="محاضرة سباق الكود", grade="12", price=100)
    code = client.post("/generate_codes/", headers=admin_h(), json={"lecture_id": lid, "count": 1}).json()["codes"][0]
    students = [create_student(grade="12") for _ in range(8)]

    def attempt(st):
        return client.post("/redeem_code/", headers=H(st["token"]), json={"code": code}).status_code

    with ThreadPoolExecutor(8) as ex:
        statuses = list(ex.map(attempt, students))
    success_count = sum(1 for sc in statuses if sc == 200)
    expect(success_count == 1, f"نفس الكود اتفعّل {success_count} مرات بالتزامن! الحالات: {statuses} (يجب جعل التحديث atomic بـ WHERE is_used=False)")


@check("BUG-02", "High", "رأس Content-Security-Policy يسمح بتحميل مكتبة KaTeX المستخدمة في الصفحات الـ 3")
def _():
    csp = client.get("/").headers.get("content-security-policy", "")
    uses_jsdelivr = any("cdn.jsdelivr.net" in html for html in PAGES.values())
    if uses_jsdelivr:
        expect("cdn.jsdelivr.net" in csp, f"CSP يمنع تحميل KaTeX من cdn.jsdelivr.net في المتصفح: {csp}")


@check("BUG-03", "Medium", "عدم وجود مسارات مكررة في FastAPI (/login/, /admin/login, /student/change_password, reset_password)")
def _():
    seen = {}
    dups = []
    for r in main.app.routes:
        if hasattr(r, "methods") and r.path not in ("/openapi.json",):
            key = (r.path, tuple(sorted(r.methods or [])))
            if key in seen:
                dups.append(f"{key[1]} {key[0]}")
            seen[key] = True
    expect(not dups, f"مسارات مكررة بنفس الاسم والطريقة في main.py (الكود الثاني ميت ومختلف القواعد): {dups}")


@check("BUG-04", "High", "توافق حفظ واستعادة مسودة الامتحان (/autosave_quiz) وتحديث التوكن بعد تغيير الباسورد في student.html")
def _():
    problems = []
    s_html = PAGES["student.html"]
    # 1) استعادة draft_answers: main.py يرسل {answers: {...}, essay_answers: {...}}
    if "draftObj.answers" not in s_html or "draftObj.essay_answers" not in s_html:
        problems.append("student.html لا يستعيد خرائط إجابات الاختيار والمقالي من المسودة")
    # 2) إرسال essay_answers منفصلة عن answers في autosave_quiz
    if "JSON.stringify({ answers: mcqAnswers, essay_answers: essayAnswers })" not in s_html:
        problems.append("student.html لا يرسل إجابات الاختيار والمقالي كحقليْن منفصلين")
    # 3) تحديث albahlas_token بعد تغيير كلمة المرور
    fn_marker = "async function submitStudentPasswordChange()"
    if fn_marker in s_html:
        fn_block = s_html.split(fn_marker, 1)[1].split("\n    async function ", 1)[0]
        if "albahlas_token" not in fn_block:
            problems.append("submitStudentPasswordChange لا يحفظ data.access_token الجديد في localStorage رغم إبطال التوكن القديم")
    else:
        problems.append("تعذر العثور على دالة submitStudentPasswordChange")
    expect(not problems, " | ".join(problems))


@check("BUG-05", "Medium", "توافق شاشة تصحيح الواجبات وفحص النظام في admin.html مع رد الباكند في main.py")
def _():
    problems = []
    a_html = PAGES["admin.html"]
    main_src = read_src("main.py")
    if '"submission_text": s.text_answer' not in main_src or "item.submission_text" not in a_html:
        problems.append("واجهة الإدارة ومصدر API لا يتفقان على حقل نص الإجابة")
    if "teacher_feedback: Optional[str]" not in main_src or "teacher_feedback: note" not in a_html:
        problems.append("واجهة الإدارة لا ترسل حقل التصحيح الذي يقبله API")
    if "only_pending: bool = Query(False)" not in main_src or "only_pending=${onlyPending}" not in a_html:
        problems.append("واجهة الإدارة وAPI لا يتفقان على فلتر الواجبات المعلقة")
    if '"tables_count": len(tables)' not in main_src or "d.tables_count" not in a_html:
        problems.append("فحص النظام لا يعرض عدد الجداول الذي يرجعه API")
    expect(not problems, " | ".join(problems))


@check("BUG-06", "Medium", "توافق الحد الأدنى لكلمة المرور في index.html (6 أحرف مثل main.py وليس 4)")
def _():
    idx = PAGES["index.html"]
    change_start = idx.find("async function submitDirectChange()")
    register_start = idx.find("async function register()")
    login_start = idx.find("async function unifiedLogin()")
    expect(
        change_start >= 0
        and register_start > change_start
        and login_start > register_start
        and "new_code.length < 6" in idx[change_start:register_start]
        and "code.length < 6" in idx[register_start:login_start]
        and 'id="rCode"' in idx
        and 'minlength="6"' in idx,
        "index.html يجب أن يفرض 6 أحرف على التسجيل وتغيير كلمة المرور بما يطابق main.py",
    )


@check("BUG-07", "High", "حماية معلمات onclick / JSON في admin.html و student.html من كسر علامات الاقتباس (')")
def _():
    bad = []
    if "onclick='importFromBank(${JSON.stringify(item)})'" in PAGES["admin.html"]:
        bad.append("admin.html: importFromBank(JSON.stringify) داخل single-quoted onclick ينكسر إذا احتوى السؤال على '")
    if "onclick=\"openQuizEditor(${q.id}, '${sanitizeHTML(q.title)}')\"" in PAGES["admin.html"]:
        bad.append("admin.html: openQuizEditor يمرر &#39; داخل onclick مما يسبب SyntaxError إذا احتوى العنوان على '")
    if "openQuizEditor(${q.id}, this.dataset.quizTitle)" not in PAGES["admin.html"]:
        bad.append("admin.html: عنوان التقييم لا يمرر عبر data attribute آمن")
    if "onclick=\"launchEmbeddedQuiz(${b.quiz_id}, '${sanitizeHTML(b.title)}')\"" in PAGES["student.html"]:
        bad.append("student.html: launchEmbeddedQuiz يمرر &#39; داخل onclick")
    expect(not bad, " | ".join(bad))


@check("BUG-08", "High", "حد محاولات الدخول من IP واحد (student_ip=120/دقيقة) يسمح بدخول 500 طالب من شبكة/بروكسي مشترك")
def _():
    # إذا اختبرنا 130 طالب مختلف من نفس IP (مثل شبكة مدرسة أو موبايل CGNAT أو Load Test)
    src = read_src("main.py")
    m = re.search(r'student_ip:\{client_ip\}",\s*max_attempts=(\d+)', src)
    limit = int(m.group(1)) if m else 9999
    expect(limit >= 500, f"حد student_ip حالياً {limit} محاولة/دقيقة فقط لكل IP، مما يمنع 500 طالب خلف NAT أو مدرسة أو بروكسي من الدخول في نفس الدقيقة (يرجع 429)")


def main_run():
    results = []
    print(f"\nتشغيل {len(CHECKS)} اختباراً شاملاً إضافياً على نسخة معزولة: {WORK}\n" + "=" * 78)
    for cid, sev, title, fn in CHECKS:
        t0 = time.perf_counter()
        status, detail = "PASS", ""
        try:
            note = fn()
            if isinstance(note, str):
                detail = note
        except Fail as e:
            status, detail = "FAIL", str(e)
        except Exception as e:
            status, detail = "ERR", f"{type(e).__name__}: {e}"
        dt = time.perf_counter() - t0
        results.append(dict(id=cid, severity=sev, title=title, status=status, detail=detail, seconds=round(dt, 2)))
        tag = {"PASS": "PASS", "FAIL": "FAIL", "ERR": "ERR "}[status]
        sev_txt = f"({sev})" if status != "PASS" else ""
        print(f"[{tag}] {cid:<8} {sev_txt:<10} {title}")
        if detail:
            print(f"          ↳ {detail}")

    p = sum(r["status"] == "PASS" for r in results)
    f = [r for r in results if r["status"] == "FAIL"]
    e = [r for r in results if r["status"] == "ERR"]
    print("=" * 78)
    print(f"النتيجة: {p} نجح | {len(f)} فشل (عيوب حقيقية مكتشفة) | {len(e)} خطأ | من {len(results)}")
    out_path = os.path.join(APP_DIR, "comprehensive_test_results.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, ensure_ascii=False, indent=2)
    try:
        main.engine.dispose()
    except Exception:
        pass
    shutil.rmtree(WORK, ignore_errors=True)
    return 1 if e else 0


if __name__ == "__main__":
    sys.exit(main_run())
