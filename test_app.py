#!/usr/bin/env python3
"""
اختبار شامل لمنصة جمال البحلس
================================
التشغيل (من نفس فولدر المشروع اللي فيه main.py و index.html و admin.html و student.html):

    pip install fastapi uvicorn sqlalchemy python-multipart python-jose bcrypt requests python-dotenv httpx
    python test_app.py

الاختبار بيشتغل على نسخة مؤقتة (فولدر temp + قاعدة بيانات جديدة وفاضية)،
يعني مش بيلمس albahlas_lms.db الحقيقية ولا فولدر uploads ولا ملف .env بتاعك.

معنى النتائج:
  PASS = السلوك صح
  FAIL = لقيت مشكلة (بنكتب التفاصيل تحتها)
  ERR  = الاختبار نفسه وقع (غالباً بسبب مشكلة تانية في الكود)
"""
import os, sys, re, json, time, shutil, tempfile, inspect, itertools, subprocess, base64
from concurrent.futures import ThreadPoolExecutor

APP_DIR = os.path.dirname(os.path.abspath(__file__))
WORK = tempfile.mkdtemp(prefix="lms_test_")
_FILE_CANDIDATES = {
    "main.py": ["main.py"],
    "index.html": ["index.html", "index_3.html", "index_2.html", "index_1.html"],
    "admin.html": ["admin.html", "admin_4.html", "admin_3.html", "admin_2.html", "admin_1.html"],
    "student.html": ["student.html", "student_3.html", "student_2.html", "student_1.html"],
}
for _target, _candidates in _FILE_CANDIDATES.items():
    for _cand in _candidates:
        _src = os.path.join(APP_DIR, _cand)
        if os.path.exists(_src):
            shutil.copy(_src, os.path.join(WORK, _target))
            break

# قيم بيئة تجريبية (مش الحقيقية)
os.environ["SECRET_KEY"] = "test-secret-key-0123456789-abcdefghij"
os.environ["ADMIN_USERNAME"] = "testadmin"
os.environ["ADMIN_PASSWORD"] = "TestAdminPass#2026"
os.chdir(WORK)
sys.path.insert(0, WORK)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

import warnings
warnings.filterwarnings("ignore")
import main
from fastapi.testclient import TestClient
from jose import jwt

client = TestClient(main.app, raise_server_exceptions=False)

# ----------------------------------------------------------------- harness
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


# ----------------------------------------------------------------- helpers
_counter = itertools.count(1000)


def new_phone():
    return "010" + f"{next(_counter):08d}"


_admin = {}


def admin_h():
    if "t" not in _admin:
        r = client.post("/admin/login", data={"username": "testadmin", "password": "TestAdminPass#2026"})
        _admin["t"] = r.json()["access_token"]
    return {"Authorization": "Bearer " + _admin["t"]}


def H(tok):
    return {"Authorization": "Bearer " + tok}


def reg(phone=None, code="pass1234", **over):
    body = dict(full_name="طالب اختبار", phone=phone if phone is not None else new_phone(),
                custom_code=code, parent_phone="01099999999", email="t@t.com", account_type="online")
    body.update(over)
    return client.post("/register/", json=body)


def student(code="pass1234", approved=True, **over):
    phone = over.pop("phone", None) or new_phone()
    r = reg(phone, code, **over)
    assert r.status_code == 200, r.text
    sid, tok = None, None
    if approved:
        sts = client.get("/students/", headers=admin_h()).json()
        sid = next(s["id"] for s in sts if s["phone"] == phone)
        client.post(f"/approve/{sid}", headers=admin_h())
        tok = client.post("/login/", json={"phone": phone, "custom_code": code}).json()["access_token"]
    return dict(phone=phone, id=sid, token=tok, code=code)


def lectures():
    return client.get("/lectures/", headers=admin_h()).json()


def add_lecture(title="محاضرة اختبار", price=100, typ="video",
                url="https://www.youtube.com/embed/abcDEF123", file=None):
    data = {"title": title, "price": str(price), "item_type": typ, "video_url": url}
    r = client.post("/add_lecture/", data=data, files=({"file": file} if file else None), headers=admin_h())
    assert r.status_code == 200, r.text
    return max(l["id"] for l in lectures())


def make_quiz(title="امتحان اختبار", n_q=2, publish=True, minutes=10):
    qid = client.post("/add_quiz_draft/", json={"title": title, "duration_minutes": minutes},
                      headers=admin_h()).json()["quiz_id"]
    for i in range(n_q):
        r = client.post("/add_single_question/", data={
            "quiz_id": qid, "question_text": f"سؤال {i+1}", "option_1": "أ", "option_2": "ب",
            "option_3": "ج", "option_4": "د", "correct_option": 2}, headers=admin_h())
        assert r.status_code == 200, r.text
    if publish:
        client.post(f"/publish_quiz/{qid}", headers=admin_h())
    return qid


def submit(tok, qid, answers=None):
    return client.post("/submit_quiz/", json={"quiz_id": qid, "answers": answers or {}}, headers=H(tok))


def upload_receipt(tok, lid, name="r.png", data=None, mime="image/png"):
    data = data if data is not None else (b"\x89PNG\r\n\x1a\n" + b"0" * 100)
    return client.post("/upload_receipt/", data={"lecture_id": str(lid)},
                       files={"file": (name, data, mime)}, headers=H(tok))


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


ROUTES = [(r.path, sorted(r.methods or [])) for r in main.app.routes if hasattr(r, "methods")]


def route_exists(path):
    return any(getattr(r, "path_regex", None) and r.path_regex.match(path) for r in main.app.routes)


def read_app_file(name):
    with open(os.path.join(APP_DIR, name), encoding="utf-8", errors="ignore") as f:
        return f.read()


PAGES = {f: read_app_file(f) for f in ("index.html", "admin.html", "student.html")}


def func_body(html, name):
    m = re.search(rf"(?:async\s+)?function\s+{name}\s*\(.*?(?=\n\s*(?:async\s+)?function\s|\Z)", html, re.S)
    return m.group(0) if m else ""


def run_isolated(code):
    """بيشغّل كود في بروسيس منفصل من غير متغيرات البيئة (زي سيرفر ماقراش .env)"""
    env = {k: v for k, v in os.environ.items()
           if k not in ("SECRET_KEY", "ADMIN_USERNAME", "ADMIN_PASSWORD", "TELEGRAM_BOT_TOKEN", "ADMIN_CHAT_ID")}
    env["PYTHONPATH"] = WORK
    cwd = tempfile.mkdtemp(prefix="lms_iso_")
    env["ALLOW_EPHEMERAL_SECRET"] = "1"
    return subprocess.run([sys.executable, "-W", "ignore", "-c", code], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=90)


# ======================================================================
#  1) التسجيل وتسجيل الدخول
# ======================================================================
@check("AUTH-01", "High", "تسجيل طالب جديد ببيانات صحيحة")
def _():
    r = reg()
    expect(r.status_code == 200 and "بانتظار" in r.json()["message"], r.text)


@check("AUTH-02", "High", "رفض تسجيل نفس رقم الهاتف مرتين")
def _():
    p = new_phone(); reg(p)
    expect(reg(p).status_code == 400)


@check("AUTH-03", "High", "رفض أرقام الهاتف الغلط (قصير/طويل/مش 010-011-012-015)")
def _():
    bad = [b for b in ["123", "0111234567", "01312345678", "010123456789", "abcdefghijk", ""]
           if reg(phone=b).status_code != 400]
    expect(not bad, f"اتقبلت: {bad}")


@check("AUTH-04", "Low", "رفض رقم هاتف فيه سطر جديد في الآخر (01012345678\\n)")
def _():
    p = new_phone(); reg(p)
    r = reg(p + "\n")
    expect(r.status_code == 400, f"اتقبل وسجّل حساب تاني لنفس الرقم (status={r.status_code}) — regex بـ $ بيقبل \\n في الآخر؛ استخدم fullmatch")


@check("AUTH-05", "Medium", "رفض الرقم السري الفاضي/الحرف الواحد")
def _():
    weak = [repr(c) for c in ("", "1") if reg(code=c).status_code == 200]
    expect(not weak, f"السيرفر قبل أرقام سرية: {weak} (الفرونت بيتأكد إنه مش فاضي بس)")


@check("AUTH-06", "Low", "رفض الاسم الفاضي في التسجيل (عن طريق الـ API مباشرة)")
def _():
    expect(reg(full_name="").status_code >= 400, "اتقبل حساب باسم فاضي")


@check("AUTH-07", "High", "account_type لازم يبقى center أو online بس (مش أي نص)")
def _():
    r = reg(account_type="<img src=x onerror=alert(1)>")
    expect(r.status_code >= 400, "السيرفر خزّن HTML في account_type، وصفحة الأدمن بتعرضه بدون escape → XSS على الأدمن")


@check("AUTH-08", "High", "ماينفعش الطالب يفعّل حسابه بنفسه بإرسال is_approved=true")
def _():
    p = new_phone(); reg(p, is_approved=True)
    r = client.post("/login/", json={"phone": p, "custom_code": "pass1234"})
    expect(r.status_code == 403, r.text)


@check("AUTH-09", "High", "دخول بباسورد غلط → 401 / حساب غير مفعّل → 403 / صح → 200+token")
def _():
    s = student(approved=False)
    expect(client.post("/login/", json={"phone": s["phone"], "custom_code": "wrong"}).status_code == 401)
    expect(client.post("/login/", json={"phone": s["phone"], "custom_code": "pass1234"}).status_code == 403)
    s2 = student()
    r = client.post("/login/", json={"phone": s2["phone"], "custom_code": "pass1234"})
    expect(r.status_code == 200 and r.json().get("access_token"))
    expect(client.post("/login/", json={"phone": "01000000000", "custom_code": "x"}).status_code == 401)


@check("AUTH-10", "High", "SQL injection في حقل الهاتف مابيعملش 500 ولا بيدخل")
def _():
    for p in ("' OR '1'='1", "01000000000'; DROP TABLE students;--"):
        r = client.post("/login/", json={"phone": p, "custom_code": "x"})
        expect(r.status_code == 401, f"status={r.status_code}")


@check("AUTH-11", "High", "دخول الإدارة: صح → 200 / غلط → 401")
def _():
    expect(client.post("/admin/login", data={"username": "testadmin", "password": "TestAdminPass#2026"}).status_code == 200)
    expect(client.post("/admin/login", data={"username": "testadmin", "password": "nope"}).status_code == 401)


@check("AUTH-12", "High", "حماية من تخمين الرقم السري للطالب (rate limit / قفل مؤقت)")
def _():
    s = student()
    codes = [client.post("/login/", json={"phone": s["phone"], "custom_code": f"wrong{i}"}).status_code for i in range(12)]
    ok = client.post("/login/", json={"phone": s["phone"], "custom_code": s["code"]}).status_code
    expect(429 in codes or ok != 200,
           f"12 محاولة غلط ورا بعض ({set(codes)}) وبعدها الصح اتقبل (status={ok}) — مفيش أي حد للمحاولات")


@check("AUTH-13", "High", "حماية من تخمين باسورد الإدارة (rate limit)")
def _():
    codes = [client.post("/admin/login", data={"username": "testadmin", "password": f"bad{i}"}).status_code for i in range(15)]
    expect(429 in codes, f"15 محاولة غلط على /admin/login كلها رجعت {set(codes)} — مفيش rate limit")


@check("AUTH-14", "High", "الطالب الموقوف (block) توكنه القديم يتوقف فوراً")
def _():
    s = student()
    ok1 = client.get("/student_lectures/", headers=H(s["token"])).status_code
    client.post(f"/block/{s['id']}", headers=admin_h())
    ok2 = client.get("/student_lectures/", headers=H(s["token"])).status_code
    expect(ok1 == 200 and ok2 in (401, 403),
           f"بعد الإيقاف التوكن لسه شغال (status={ok2}) — ومدته 7 أيام. get_current_student مابيراجعش is_approved")


@check("AUTH-15", "Critical", "توكن منتهي / متلاعب فيه / alg=none كلهم مرفوضين")
def _():
    s = student()
    exp_tok = jwt.encode({"sub": s["phone"], "role": "student", "exp": int(time.time()) - 10}, main.SECRET_KEY, algorithm="HS256")
    expect(client.get("/grades/", headers=H(exp_tok)).status_code == 401, "توكن منتهي اتقبل")
    p = s["token"].split(".")
    forged = p[0] + "." + b64({"sub": s["phone"], "role": "admin", "exp": int(time.time()) + 600}) + "." + p[2]
    expect(client.get("/students/", headers=H(forged)).status_code == 401, "توكن متعدّل الـ payload اتقبل")
    none_tok = b64({"alg": "none", "typ": "JWT"}) + "." + b64({"sub": "admin", "role": "admin", "exp": int(time.time()) + 600}) + "."
    expect(client.get("/students/", headers=H(none_tok)).status_code == 401, "توكن alg=none اتقبل")


# ======================================================================
#  2) الصلاحيات (Authorization)
# ======================================================================
ADMIN_CALLS = [
    ("GET", "/students/", {}), ("POST", "/approve/1", {}), ("POST", "/block/1", {}),
    ("POST", "/add_lecture/", {"data": {"title": "x", "item_type": "video"}}),
    ("POST", "/generate_codes/", {"json": {"lecture_id": 1, "count": 1}}),
    ("POST", "/instant_activate/", {"json": {"student_phone": "01000000000", "lecture_id": 1}}),
    ("GET", "/pending_receipts/", {}), ("POST", "/approve_receipt/1", {}), ("POST", "/reject_receipt/1", {}),
    ("POST", "/add_quiz_draft/", {"json": {"title": "x", "duration_minutes": 5}}),
    ("POST", "/generate_local_ai_quiz/", {"json": {"topic": "x", "num_questions": 1, "duration_minutes": 5}}),
    ("POST", "/add_single_question/", {"data": {"quiz_id": 1, "question_text": "q", "option_1": "a", "option_2": "b", "option_3": "c", "option_4": "d", "correct_option": 1}}),
    ("POST", "/edit_question/1", {"json": {"question_text": "q", "option_1": "a", "option_2": "b", "option_3": "c", "option_4": "d", "correct_option": 1}}),
    ("POST", "/publish_quiz/1", {}), ("POST", "/answer_question/1", {"json": {"answer_text": "x"}}),
]


@check("AZ-01", "Critical", "كل endpoints الإدارة (15) ترفض الطلب من غير توكن (401)")
def _():
    bad = [p for m, p, kw in ADMIN_CALLS if client.request(m, p, **kw).status_code != 401]
    expect(not bad, f"مش بترجع 401: {bad}")


@check("AZ-02", "Critical", "كل endpoints الإدارة ترفض توكن الطالب (403)")
def _():
    s = student()
    bad = [p for m, p, kw in ADMIN_CALLS if client.request(m, p, headers=H(s["token"]), **kw).status_code != 403]
    expect(not bad, f"الطالب عدّى على: {bad}")


@check("AZ-03", "High", "توكن الإدارة مايقدرش يستخدم endpoints الطالب (تسليم/تفعيل كود)")
def _():
    for m, p, kw in (("GET", "/grades/", {}), ("POST", "/redeem_code/", {"json": {"code": "X"}}),
                     ("POST", "/submit_quiz/", {"json": {"quiz_id": 1, "answers": {}}})):
        expect(client.request(m, p, headers=admin_h(), **kw).status_code == 403, p)


@check("AZ-04", "Critical", "الطالب غير المشترك مايشوفش رابط المحاضرة المدفوعة (في /lectures/)")
def _():
    add_lecture(title="مدفوعة سرية", price=200, url="https://www.youtube.com/embed/PAID_SECRET_XYZ")
    s = student()
    r = client.get("/lectures/", headers=H(s["token"]))
    expect("PAID_SECRET_XYZ" not in r.text,
           "أي طالب مسجّل بيجيب /lectures/ ويشوف رابط الفيديو المدفوع (وكمان مسار الملفات) من غير ما يدفع — الـ endpoint ده لازم يبقى للأدمن بس")


@check("AZ-05", "High", "/student_lectures/ بتقفل المحتوى المدفوع وبتفتحه بعد التفعيل")
def _():
    lid = add_lecture(price=100)
    s = student()
    item = next(l for l in client.get("/student_lectures/", headers=H(s["token"])).json() if l["id"] == lid)
    expect(item["is_unlocked"] is False and item["url"] == "#", str(item))
    client.post("/instant_activate/", json={"student_phone": s["phone"], "lecture_id": lid}, headers=admin_h())
    item = next(l for l in client.get("/student_lectures/", headers=H(s["token"])).json() if l["id"] == lid)
    expect(item["is_unlocked"] is True and "PAID" not in item["url"] and item["url"].startswith("http"), str(item))


@check("AZ-06", "Critical", "ملف المحاضرة المدفوعة مش متاح على /uploads/ بدون تسجيل دخول")
def _():
    lid = add_lecture(title="ملف مدفوع", price=150, typ="file", url="",
                      file=("secret.pdf", b"%PDF-1.4 PAID-CONTENT", "application/pdf"))
    path = next(l["file_path_or_url"] for l in lectures() if l["id"] == lid)
    s = student()
    expect(client.get(f"/download_lecture/{lid}", headers=H(s["token"])).status_code == 403, "download_lecture لازم يرفض غير المشترك")
    r = client.get(path)  # من غير أي توكن
    expect(r.status_code in (401, 403, 404),
           f"الملف المدفوع اتحمّل من /uploads/ مباشرة بدون أي تسجيل دخول (status={r.status_code}) — الـ mount بيعدّي حماية download_lecture")


@check("AZ-07", "High", "زرار 'تحميل / فتح الملف' (رابط عادي) بيفتح الملف للطالب المشترك")
def _():
    lid = add_lecture(title="ملف مجاني", price=0, typ="file", url="", file=("free.pdf", b"%PDF free", "application/pdf"))
    s = student()
    url = next(l["url"] for l in client.get("/student_lectures/", headers=H(s["token"])).json() if l["id"] == lid)
    r = client.get(url)  # زي ما المتصفح بيعمل لما تدوس على <a href target=_blank>: مفيش Authorization header
    expect(r.status_code == 200, f"الرابط {url} رجّع {r.status_code} ({r.text[:40]}) — التوكن في localStorage مابيتبعتش مع الروابط")
    r2 = client.get(url, headers=H(s["token"]))
    expect(r2.status_code == 200 and r2.content == b"%PDF free", "حتى بالتوكن الملف مش بيرجع صح")


@check("AZ-08", "Medium", "أسئلة الامتحان غير المنشور (مسودة) مش بتظهر للطلاب")
def _():
    qid = make_quiz("مسودة سرية", publish=False)
    s = student()
    r = client.get(f"/quiz_questions/{qid}", headers=H(s["token"]))
    expect(r.status_code in (403, 404), f"الطالب جاب أسئلة مسودة (status={r.status_code}) — endpoint مابيراجعش is_published")


@check("AZ-09", "Low", "قايمة /quizzes/ بتخفي المسودات عن الطلاب")
def _():
    make_quiz("مسودة مخفية 77", publish=False)
    s = student()
    titles = [q["title"] for q in client.get("/quizzes/", headers=H(s["token"])).json()]
    expect("مسودة مخفية 77" not in titles)


@check("AZ-10", "Medium", "الطالب مايقدرش يسلّم امتحان لسه متنشرش")
def _():
    qid = make_quiz("مسودة تسليم", publish=False)
    s = student()
    r = submit(s["token"], qid)
    expect(r.status_code >= 400, f"التسليم اتقبل على مسودة (status={r.status_code})")


@check("AZ-11", "Critical", "الإجابات الصحيحة مابتتسربش للطالب في /quiz_questions/")
def _():
    qid = make_quiz("إخفاء الإجابات")
    s = student()
    r = client.get(f"/quiz_questions/{qid}", headers=H(s["token"]))
    expect(r.status_code == 200 and "correct_option" not in r.text, "correct_option ظاهر للطالب")


@check("AZ-12", "Medium", "/students/ مابترجعش هاش الرقم السري")
def _():
    student()
    expect("custom_code_hash" not in client.get("/students/", headers=admin_h()).text,
           "رد /students/ فيه custom_code_hash لكل الطلاب — مالوش لازم في المتصفح")


# ======================================================================
#  3) الرفع (Uploads)
# ======================================================================
@check("UP-01", "High", "السيرفر يرفض رفع ملفات مش صور كإيصال (مثلاً .html)")
def _():
    lid = add_lecture(price=50); s = student()
    r = upload_receipt(s["token"], lid, "evil.html", b"<h1>x</h1>", "text/html")
    served = ""
    if r.status_code == 200:
        rec = client.get("/pending_receipts/", headers=admin_h()).json()
        img = [x["image"] for x in rec if x["phone"] == s["phone"]][-1]
        served = f" — واتقدّم من /uploads بنوع {client.get(img).headers.get('content-type')}"
    expect(r.status_code >= 400, f"اتقبل ملف .html (status={r.status_code}){served}. الأدمن بيفتح الإيصال بـ target=_blank → الصفحة بتشتغل على نفس الـ origin اللي فيه توكن الأدمن")


@check("UP-02", "Medium", "في حد أقصى لحجم الملف المرفوع (جربنا 21MB)")
def _():
    lid = add_lecture(price=50); s = student()
    r = upload_receipt(s["token"], lid, "big.png", b"0" * (21 * 1024 * 1024))
    expect(r.status_code in (400, 413, 422), f"ملف 21MB اتقبل (status={r.status_code}) — أي طالب يقدر يملّي الهارد")


@check("UP-03", "Low", "رفض إيصال لمحاضرة مش موجودة")
def _():
    s = student()
    expect(upload_receipt(s["token"], 999999).status_code >= 400, "اتقبل إيصال لمحاضرة id=999999")


@check("UP-04", "High", "رفض رفع .svg/.html كصورة في المنتدى")
def _():
    s = student()
    r = client.post("/ask_question/", data={"question_text": "سؤال"},
                    files={"image": ("x.svg", b"<svg xmlns='http://www.w3.org/2000/svg' onload='1'/>", "image/svg+xml")},
                    headers=H(s["token"]))
    expect(r.status_code >= 400, f"اتقبل .svg كصورة (status={r.status_code})")


@check("UP-05", "Low", "رفض نوع محتوى/سعر غير منطقي عند إضافة محاضرة")
def _():
    bad = []
    for d in ({"title": "x", "price": "-5", "item_type": "video", "video_url": "http://a.b"},
              {"title": "x", "price": "0", "item_type": "exe", "video_url": "http://a.b"}):
        if client.post("/add_lecture/", data=d, headers=admin_h()).status_code == 200:
            bad.append(f"price={d['price']}, type={d['item_type']}")
    expect(not bad, f"اتقبل: {bad}")


@check("UP-06", "High", "اسم الملف المرفوع (../../evil.txt) مايقدرش يكتب برا فولدر uploads")
def _():
    lid = add_lecture(price=50); s = student()
    upload_receipt(s["token"], lid, "../../evil.txt", b"hi", "text/plain")
    expect(not os.path.exists(os.path.join(os.path.dirname(WORK), "evil.txt")) and not os.path.exists(os.path.join(WORK, "evil.txt")))


# ======================================================================
#  4) الامتحانات
# ======================================================================
@check("QZ-01", "High", "مسار الامتحان كامل: إنشاء → نشر → حل → تصحيح صحيح → ظهور في الأرشيف")
def _():
    qid = make_quiz("امتحان كامل", n_q=3)
    s = student()
    qs = client.get(f"/quiz_questions/{qid}", headers=H(s["token"])).json()
    ans = {str(q["id"]): 2 for q in qs}; ans[str(qs[0]["id"])] = 1
    r = submit(s["token"], qid, ans)
    expect(r.status_code == 200 and "2 من 3" in r.json()["score"], r.text)
    expect(len(client.get("/grades/", headers=H(s["token"])).json()) == 1)


@check("QZ-02", "High", "منع تسليم نفس الامتحان مرتين")
def _():
    qid = make_quiz("مرة واحدة"); s = student()
    expect(submit(s["token"], qid).status_code == 200)
    expect(submit(s["token"], qid).status_code == 400)


@check("QZ-03", "Medium", "تسليم امتحان مش موجود → خطأ واضح (مش 500)")
def _():
    s = student()
    r = submit(s["token"], 999999)
    expect(400 <= r.status_code < 500, f"status={r.status_code} (الكود بيعمل quiz.title على None)")


@check("QZ-04", "Medium", "تسليم امتحان من غير أسئلة مايعملش 500 (قسمة على صفر)")
def _():
    qid = make_quiz("فاضي", n_q=0); s = student()
    r = submit(s["token"], qid)
    expect(r.status_code < 500, f"status={r.status_code} — len(qs)=0 في المقام")


@check("QZ-05", "Low", "مايتنشرش امتحان من غير أسئلة")
def _():
    qid = make_quiz("فاضي للنشر", n_q=0, publish=False)
    r = client.post(f"/publish_quiz/{qid}", headers=admin_h())
    expect(r.status_code >= 400, "اتنشر امتحان فاضي والطلاب هيشوفوه")


@check("QZ-06", "Medium", "امتحانين بنفس العنوان: الطالب يقدر يحل الاتنين")
def _():
    q1 = make_quiz("نفس العنوان"); q2 = make_quiz("نفس العنوان"); s = student()
    expect(submit(s["token"], q1).status_code == 200)
    r = submit(s["token"], q2)
    expect(r.status_code == 200, f"التاني اترفض (status={r.status_code}) — الفحص بيتم على quiz_title مش quiz_id")


@check("QZ-07", "Low", "رفض إجابات خارج 1-4 (مثلاً 99 أو -1)")
def _():
    qid = make_quiz("إجابات غريبة"); s = student()
    qid_q = client.get(f"/quiz_questions/{qid}", headers=H(s["token"])).json()[0]["id"]
    r = submit(s["token"], qid, {str(qid_q): 99})
    expect(r.status_code >= 400, "اتقبلت إجابة رقم 99")


@check("QZ-08", "Medium", "السيرفر هو اللي بيفرض وقت الامتحان (فيه بداية محاولة متسجّلة)")
def _():
    expect(any("start" in p or "attempt" in p for p, _m in ROUTES),
           "مفيش endpoint لبدء المحاولة. التايمر في المتصفح بس؛ الطالب يعمل Refresh فيبدأ من الأول، أو يسلّم بعد ساعة")


@check("QZ-09", "Medium", "تعديل سؤال برقم إجابة صحيحة خارج 1-4 مرفوض")
def _():
    qid = make_quiz("تعديل"); qq = client.get(f"/quiz_questions/{qid}", headers=admin_h()).json()[0]["id"]
    r = client.post(f"/edit_question/{qq}", json={"question_text": "q", "option_1": "a", "option_2": "b", "option_3": "c", "option_4": "d", "correct_option": 9}, headers=admin_h())
    expect(r.status_code >= 400, "اتقبل correct_option=9 → السؤال ده كل الطلبة هيغلطوا فيه")


@check("QZ-10", "Medium", "عنوان الامتحان المولّد مايفضلش 'مسودة الذكاء الاصطناعي:' بعد النشر")
def _():
    qid = client.post("/generate_local_ai_quiz/", json={"topic": "الكهربية", "num_questions": 3, "duration_minutes": 10}, headers=admin_h()).json()["quiz_id"]
    client.post(f"/publish_quiz/{qid}", headers=admin_h())
    s = student()
    t = next(q["title"] for q in client.get("/quizzes/", headers=H(s["token"])).json() if q["id"] == qid)
    expect(not t.startswith("مسودة"), f"الطالب هيشوف الاسم «{t}» ومفيش endpoint لتغيير العنوان")


@check("QZ-11", "Medium", "توليد الأسئلة: العدد المطلوب بيتحقق أو بيتنبّه المستخدم")
def _():
    r = client.post("/generate_local_ai_quiz/", json={"topic": "x", "num_questions": 25, "duration_minutes": 10}, headers=admin_h())
    n = len(client.get(f"/quiz_questions/{r.json()['quiz_id']}", headers=admin_h()).json()) if r.status_code == 200 else None
    expect(r.status_code >= 400 or n == 25, f"طلبت 25 سؤال وجاله {n} من غير أي تنبيه (بنك ثابت 10 أسئلة بس)")


@check("QZ-12", "Medium", "الموضوع (topic) فعلاً بيأثر على الأسئلة المولّدة")
def _():
    def texts(topic):
        qid = client.post("/generate_local_ai_quiz/", json={"topic": topic, "num_questions": 10, "duration_minutes": 5}, headers=admin_h()).json()["quiz_id"]
        return {q["question_text"] for q in client.get(f"/quiz_questions/{qid}", headers=admin_h()).json()}
    expect(texts("الضوء والبصريات") != texts("الديناميكا الحرارية"),
           "موضوعين مختلفين رجّعوا نفس الـ10 أسئلة (كلها كهربية) — الـ 'مساعد AI' بيتجاهل الموضوع")


@check("QZ-13", "Low", "عدد أسئلة سالب مايعملش 500")
def _():
    r = client.post("/generate_local_ai_quiz/", json={"topic": "x", "num_questions": -3, "duration_minutes": 5}, headers=admin_h())
    expect(r.status_code < 500, f"status={r.status_code} (random.sample بعدد سالب)")


@check("QZ-14", "Medium", "تسليم الامتحان 8 مرات في نفس اللحظة يسجّل درجة واحدة بس")
def _():
    qid = make_quiz("سباق"); s = student()
    with ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(lambda _i: submit(s["token"], qid).status_code, range(8)))
    n = len(client.get("/grades/", headers=H(s["token"])).json())
    expect(n == 1, f"اتسجل {n} درجات (status: {sorted(codes)}) — الفحص والإدخال مش atomic ومفيش unique constraint")


# ======================================================================
#  5) المنتدى
# ======================================================================
@check("FM-01", "High", "المنتدى: الطالب يسأل → المدرس يرد → السؤال يختفي من قايمة المدرس → الطالب يشوف الرد")
def _():
    s = student()
    expect(client.post("/ask_question/", data={"question_text": "ما هو قانون أوم؟"}, headers=H(s["token"])).status_code == 200)
    q = [x for x in client.get("/questions/", headers=admin_h()).json() if x["question_text"] == "ما هو قانون أوم؟"][-1]
    client.post(f"/answer_question/{q['id']}", json={"answer_text": "V = I R"}, headers=admin_h())
    expect(q["id"] not in [x["id"] for x in client.get("/questions/", headers=admin_h()).json()])
    expect(any("V = I R" in x["answer_text"] for x in client.get("/questions/", headers=H(s["token"])).json()))


@check("FM-02", "Low", "رفض سؤال مكوّن من مسافات بس")
def _():
    s = student()
    expect(client.post("/ask_question/", data={"question_text": "   "}, headers=H(s["token"])).status_code >= 400, "اتقبل سؤال فاضي")


@check("FM-03", "Medium", "المدرس يشوف صورة المسألة اللي الطالب رفعها (في تاب المنتدى بالأدمن)")
def _():
    expect("image_path" in func_body(PAGES["admin.html"], "loadForum"),
           "loadForum في admin.html مابتعرضش q.image_path؛ الطالب بيرفع صورة المسألة والمدرس مابيشوفهاش")


# ======================================================================
#  6) وظائف الإدارة
# ======================================================================
@check("AD-01", "High", "المدرس يقدر يشوف الأكواد اللي ولّدها (فيه GET endpoint للأكواد)")
def _():
    expect(any("GET" in m and "code" in p for p, m in ROUTES),
           "مفيش endpoint ولا زرار يعرض/يطبع الأكواد المتولّدة: الأدمن بيدوس 'توليد' ويطلع 'تم' ومايشوفش ولا كود")


@check("AD-02", "Medium", "حد أقصى لعدد الأكواد في الطلب الواحد (جربنا 20,001)")
def _():
    lid = add_lecture(price=10)
    r = client.post("/generate_codes/", json={"lecture_id": lid, "count": 20001}, headers=admin_h())
    expect(r.status_code >= 400, "اتقبل 20,001 كود في طلب واحد (مفيش سقف)")


@check("AD-03", "Low", "توليد أكواد / تفعيل لحظي لمحاضرة مش موجودة مرفوض")
def _():
    s = student(); bad = []
    if client.post("/generate_codes/", json={"lecture_id": 999999, "count": 1}, headers=admin_h()).status_code == 200: bad.append("generate_codes")
    if client.post("/instant_activate/", json={"student_phone": s["phone"], "lecture_id": 999999}, headers=admin_h()).status_code == 200: bad.append("instant_activate")
    expect(not bad, f"اتقبل على lecture_id=999999: {bad}")


@check("AD-04", "High", "المدرس يقدر يشوف درجات الطلاب (فيه endpoint للأدمن)")
def _():
    expect(any("grade" in p and "GET" in m and p != "/grades/" for p, m in ROUTES),
           "الدرجات متاحة للطالب بس (/grades/)، مفيش أي شاشة أو endpoint للمدرس يشوف نتايج الطلاب")


@check("AD-05", "Medium", "المدرس يقدر يعدّل/يمسح محاضرة أو طالب أو امتحان (فيه PUT/DELETE)")
def _():
    expect(any(("DELETE" in m or "PUT" in m or "PATCH" in m) for _p, m in ROUTES),
           "مفيش ولا endpoint لحذف/تعديل: لو نشرت محاضرة بسعر غلط أو امتحان غلط مفيش طريقة تصلّحه من اللوحة")


@check("AD-06", "High", "أكواد السنتر: استخدام كود صح يفتح المحاضرة + منع إعادة الاستخدام + رفض كود غلط")
def _():
    lid = add_lecture(price=100)
    client.post("/generate_codes/", json={"lecture_id": lid, "count": 2}, headers=admin_h())
    with main.SessionLocal() as db:
        codes = [c.code for c in db.query(main.CenterCodeDB).filter_by(lecture_id=lid).all()]
    expect(len(codes) == 2, f"اتولد {len(codes)}")
    s1, s2 = student(), student()
    expect(client.post("/redeem_code/", json={"code": "WRONG123"}, headers=H(s1["token"])).status_code == 400)
    expect(client.post("/redeem_code/", json={"code": codes[0]}, headers=H(s1["token"])).status_code == 200)
    expect(next(l for l in client.get("/student_lectures/", headers=H(s1["token"])).json() if l["id"] == lid)["is_unlocked"])
    expect(client.post("/redeem_code/", json={"code": codes[0]}, headers=H(s2["token"])).status_code == 400, "الكود اتستخدم مرتين")


@check("AD-07", "High", "مسار الإيصال: رفع → ظهوره للأدمن → قبول → فتح المحاضرة / رفض")
def _():
    lid = add_lecture(price=100); s = student()
    expect(upload_receipt(s["token"], lid).status_code == 200)
    rid = [x["id"] for x in client.get("/pending_receipts/", headers=admin_h()).json() if x["phone"] == s["phone"]][-1]
    expect(client.post(f"/approve_receipt/{rid}", headers=admin_h()).status_code == 200)
    expect(next(l for l in client.get("/student_lectures/", headers=H(s["token"])).json() if l["id"] == lid)["is_unlocked"])
    s2 = student(); upload_receipt(s2["token"], lid)
    rid2 = [x["id"] for x in client.get("/pending_receipts/", headers=admin_h()).json() if x["phone"] == s2["phone"]][-1]
    client.post(f"/reject_receipt/{rid2}", headers=admin_h())
    expect(not next(l for l in client.get("/student_lectures/", headers=H(s2["token"])).json() if l["id"] == lid)["is_unlocked"])


@check("AD-08", "High", "المحاضرة المجانية (سعر 0) مفتوحة لكل الطلاب، والملف بيتحمّل بالتوكن")
def _():
    lid = add_lecture(title="مجانية", price=0, typ="file", url="", file=("f.pdf", b"%PDF-free-content", "application/pdf"))
    s = student()
    expect(next(l for l in client.get("/student_lectures/", headers=H(s["token"])).json() if l["id"] == lid)["is_unlocked"])
    r = client.get(f"/download_lecture/{lid}", headers=H(s["token"]))
    expect(r.status_code == 200 and r.content == b"%PDF-free-content")


@check("AD-09", "Low", "رفض محاضرة فيديو من غير رابط / ملف من غير رفع")
def _():
    bad = []
    for d in ({"title": "x", "price": "0", "item_type": "video", "video_url": ""},
              {"title": "y", "price": "0", "item_type": "file", "video_url": ""}):
        if client.post("/add_lecture/", data=d, headers=admin_h()).status_code == 200:
            bad.append(d["item_type"])
    expect(not bad, f"اتنشر محتوى فاضي من نوع: {bad} — الطالب هيشوف كارت فاضي")


@check("AD-10", "Medium", "محاضرة 'ملف' بمسار نصي (main.py) مايخليش الطالب يحمّل ملفات السيرفر")
def _():
    lid = add_lecture(title="مسار", price=0, typ="file", url="main.py", file=None)
    s = student()
    r = client.get(f"/download_lecture/{lid}", headers=H(s["token"]))
    expect(not (r.status_code == 200 and b"FastAPI" in r.content),
           "download_lecture بيقدّم أي ملف على السيرفر حسب الـ video_url (حتى .env / الداتابيز). خطر لو توكن الأدمن اتسرق")


@check("ADM-01", "Low", "العمليات على ID مش موجود ترجع 404 (مش 'تم بنجاح')")
def _():
    q = {"json": {"question_text": "q", "option_1": "a", "option_2": "b", "option_3": "c", "option_4": "d", "correct_option": 1}}
    calls = [("/approve/999999", {}), ("/block/999999", {}), ("/approve_receipt/999999", {}), ("/reject_receipt/999999", {}),
             ("/publish_quiz/999999", {}), ("/answer_question/999999", {"json": {"answer_text": "x"}}), ("/edit_question/999999", q)]
    bad = [p for p, kw in calls if client.post(p, headers=admin_h(), **kw).status_code == 200]
    expect(not bad, "رجّعت 200 + رسالة نجاح لـ: " + ", ".join(bad))


# ======================================================================
#  7) الإعدادات والنشر
# ======================================================================
@check("CFG-01", "High", "ملف .env موجود جنب main.py (اسمه .env بالظبط)")
def _():
    names = [n for n in os.listdir(APP_DIR) if n in (".env", "_env", "env", ".env.txt")]
    expect(".env" in names, f"الملفات اللي لقيتها: {names}. load_dotenv() بيدوّر على '.env' بالظبط؛ لو اسمه _env السيرفر مش هيقراه")


@check("CFG-02", "Critical", "مفيش SECRET_KEY افتراضي مكتوب في الكود")
def _():
    src = read_app_file("main.py")
    has_fallback = "fallback-secret-key" in src
    detail = ""
    if has_fallback:
        code = ('import main\nfrom fastapi.testclient import TestClient\nfrom jose import jwt\nfrom datetime import datetime, timedelta\n'
                'c = TestClient(main.app, raise_server_exceptions=False)\n'
                't = jwt.encode({"sub":"admin","role":"admin","exp":datetime.utcnow()+timedelta(minutes=5)}, "fallback-secret-key", algorithm="HS256")\n'
                'print("STATUS", c.get("/students/", headers={"Authorization":"Bearer "+t}).status_code)')
        out = run_isolated(code).stdout
        detail = f" — جربت في بيئة من غير .env: توكن أدمن موقّع بالمفتاح الافتراضي اتقبل؟ → {out.strip() or 'ERR'}"
    expect(not has_fallback, "os.getenv('SECRET_KEY', 'fallback-secret-key'): لو .env ماتحملش أي حد يزوّر توكن أدمن" + detail)


@check("CFG-03", "High", "requirements.txt فيه كل المكتبات اللي main.py بيستوردها")
def _():
    present = {re.split(r"[=<>\[ ;~]", l.strip().lower())[0] for l in read_app_file("requirements.txt").splitlines() if l.strip() and not l.startswith("#")}
    needed = {"fastapi", "uvicorn", "sqlalchemy", "python-multipart", "python-jose", "bcrypt", "requests", "python-dotenv"}
    missing = sorted(needed - present)
    unused = sorted(present & {"google-generativeai"})
    expect(not missing, f"ناقص: {missing} — pip install -r requirements.txt على سيرفر جديد → السيرفر مش هيشتغل (ModuleNotFoundError). وفيه مكتبة مش مستخدمة: {unused}")


@check("CFG-04", "Critical", "مفيش توكن بوت تيليجرام مكتوب صراحةً في ملفات الكود")
def _():
    pat = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")
    hits = []
    for fn in os.listdir(APP_DIR):
        p = os.path.join(APP_DIR, fn)
        if (os.path.isfile(p) and fn not in (".env", "_env", os.path.basename(__file__))
                and not fn.endswith((".db", ".pyc", ".png", ".jpg"))):
            if pat.search(open(p, encoding="utf-8", errors="ignore").read()):
                hits.append(fn)
    expect(not hits, f"توكن بوت تيليجرام مكتوب في: {hits}. اعمل Revoke من BotFather (/revoke) واحذف الملف قبل أي رفع على GitHub/سيرفر")


@check("CFG-05", "Medium", "التطبيق بيشتغل لو اتشغّل من فولدر غير فولدر المشروع")
def _():
    out = run_isolated('import main\nfrom fastapi.testclient import TestClient\n'
                       'print("STATUS", TestClient(main.app, raise_server_exceptions=False).get("/").status_code)').stdout.strip()
    expect(out == "STATUS 200", f"{out or 'crash'} — المسارات (index.html / uploads / القاعدة) نسبية للـ cwd؛ لو شغّلته من systemd/Docker من مكان تاني هيعمل قاعدة بيانات فاضية جديدة وصفحات 500")


@check("CFG-06", "Low", "صفحات /docs و /openapi.json مقفولة في الإنتاج")
def _():
    codes = {p: client.get(p).status_code for p in ("/docs", "/openapi.json", "/redoc")}
    expect(all(c == 404 for c in codes.values()), f"متاحة للكل: {codes} — بتعرض كل الـ endpoints بما فيها الإدارة")


@check("CFG-07", "Low", "Security headers أساسية (nosniff / X-Frame-Options / CSP)")
def _():
    h = client.get("/").headers
    missing = [x for x in ("x-content-type-options", "x-frame-options", "content-security-policy") if x not in h]
    expect(not missing, f"ناقصة: {missing}")


@check("PERF-03", "Medium", "endpoints الرفع مش async مع I/O متزامن (بتقفل السيرفر كله أثناء الرفع)")
def _():
    bad = []
    for r in main.app.routes:
        ep = getattr(r, "endpoint", None)
        if ep and inspect.iscoroutinefunction(ep) and getattr(ep, "__module__", "") == "main":
            src = inspect.getsource(ep)
            if "shutil.copyfileobj" in src or "db." in src:
                bad.append(r.path)
    expect(not bad, "async def + قراءة/كتابة ملفات وقاعدة بيانات متزامنة في: " + ", ".join(bad) + " — غيّرها لـ def عادية")


# ======================================================================
#  8) الواجهة (فحص ثابت للـ HTML/JS) — مش بديل عن متصفح حقيقي
# ======================================================================
@check("FE-01", "High", "كل الـ API endpoints اللي الصفحات بتناديها موجودة")
def _():
    missing = []
    for f, html in PAGES.items():
        for m in re.finditer(r"(?:authFetch|adminFetch|fetch)\(\s*[`'\"](/[^`'\"?]*)", html):
            p = re.sub(r"\$\{[^}]+\}", "1", m.group(1))
            if p.startswith("/1/"):
                continue
            if not route_exists(p):
                missing.append(f"{f}: {p}")
    for p in ("/approve/1", "/block/1", "/approve_receipt/1", "/reject_receipt/1"):
        if not route_exists(p):
            missing.append(p)
    expect(not missing, f"{missing}")


@check("FE-02", "High", "كل دوال onclick ليها تعريف في الصفحة")
def _():
    missing = []
    for f, html in PAGES.items():
        defined = set(re.findall(r"function\s+(\w+)", html))
        for fn in set(re.findall(r'onclick="(\w+)\(', html)):
            if fn not in defined:
                missing.append(f"{f}:{fn}")
    expect(not missing, f"{missing}")


@check("FE-03", "High", "الأرقام اللي الفرونت بيبعتها كـ string (duration/lecture_id) السيرفر بيقبلها")
def _():
    r = client.post("/add_quiz_draft/", json={"title": "x", "duration_minutes": "10"}, headers=admin_h())
    expect(r.status_code == 200, r.text)
    lid = add_lecture(price=1)
    r = client.post("/generate_codes/", json={"lecture_id": str(lid), "count": "2"}, headers=admin_h())
    expect(r.status_code == 200, r.text)


@check("FE-04", "High", "الصفحات بتتأكد من نجاح الطلب قبل ما تقول 'تم بنجاح'")
def _():
    bad = []
    for f in ("student.html", "admin.html"):
        for name in re.findall(r"(?:async\s+)?function\s+(\w+)", PAGES[f]):
            b = func_body(PAGES[f], name)
            if re.search(r"alert\([\"'`]\s*(?:تم\b|[^\"'`]*بنجاح)", b) and ".ok" not in b and "res.status" not in b:
                bad.append(f"{f}:{name}")
    expect(not bad, f"بتعرض رسالة نجاح حتى لو السيرفر رجّع خطأ (مثلاً كود تفعيل غلط): {bad}")


@check("XSS-01", "High", "الحقول اللي بتيجي من الطالب/الإدارة بتتعرض بـ escape في innerHTML")
def _():
    raw = [(f, e) for f, e in (
        ("admin.html", "<td>${s.account_type}</td>"), ("admin.html", "<td>${s.phone}</td>"),
        ("admin.html", "${x.phone}"), ("admin.html", 'value="${q.question_text}"'), ("admin.html", 'value="${q.option_1}"'),
        ("student.html", "'${q.title}'"), ("student.html", "${cUser.account_type}"), ("student.html", 'src="${l.url}"'))
        if e in PAGES[f]]
    expect(not raw, "بتتحط في الـ HTML بدون sanitizeHTML: " + " | ".join(f"{f} → {e}" for f, e in raw))


@check("A11Y-01", "Medium", "كل input/select/textarea ليه label أو aria-label (مش placeholder بس)")
def _():
    out = {}
    for f, html in PAGES.items():
        tags = re.findall(r"<(?:input|select|textarea)\b[^>]*>", html)
        n = len([t for t in tags if "aria-label" not in t and 'type="file"' not in t])
        has_for = len(re.findall(r"<label[^>]*\bfor=", html))
        if n and not has_for:
            out[f] = n
    expect(not out, f"عناصر إدخال بدون label: {out}")


@check("A11Y-02", "Medium", "العناصر القابلة للضغط (div/a بـ onclick) تتفتح بالكيبورد (tabindex/role/href)")
def _():
    out = {}
    for f, html in PAGES.items():
        els = re.findall(r"<(?:div|span|a|p|li)\b[^>]*onclick=[^>]*>", html)
        n = len([e for e in els if "tabindex" not in e and "role=" not in e and "href=" not in e])
        if n:
            out[f] = n
    expect(not out, f"عناصر مش بتتركّز بالـ Tab: {out} (تابات اللوحات ورابط 'إنشاء حساب')")


@check("A11Y-03", "Medium", "تسجيل الدخول بيشتغل بزرار Enter (<form> أو keydown)")
def _():
    h = PAGES["index.html"]
    expect("<form" in h or "keydown" in h or "keypress" in h or "keyup" in h,
           "مفيش <form> ولا مستمع لـ Enter في index.html — لازم الطالب يدوس بالماوس/اللمس على 'دخول'")


@check("A11Y-04", "Low", "حقول الهاتف نوعها type=tel (كيبورد أرقام على الموبايل)")
def _():
    bad = []
    for f, html in PAGES.items():
        for m in re.finditer(r"<input[^>]*id=\"(lPhone|rPhone|rParent|instPhone)\"[^>]*>", html):
            if 'type="tel"' not in m.group(0):
                bad.append(m.group(1))
    expect(not bad, f"حقول هاتف بـ type=text: {bad}")


@check("A11Y-05", "Low", "تباين الألوان (WCAG AA ≥ 4.5:1) للنص على الأزرار والعناوين")
def _():
    def lum(hexc):
        h = hexc.lstrip("#"); r, g, b = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)

    def ratio(a, b):
        la, lb = sorted((lum(a), lum(b)), reverse=True)
        return (la + 0.05) / (lb + 0.05)
    pairs = {"زرار btn-success (أبيض على #1e7e34)": ("#ffffff", "#1e7e34"), "زرار btn-danger (أبيض على #dc3545)": ("#ffffff", "#dc3545"),
             "btn/tab (أبيض على #0056b3)": ("#ffffff", "#0056b3"), "عنوان (أصفر على أسود)": ("#f1c40f", "#000000"),
             "نص ثانوي (#ccc على أسود)": ("#cccccc", "#000000")}
    low = {k: round(ratio(*v), 2) for k, v in pairs.items() if ratio(*v) < 4.5}
    expect(not low, f"أقل من 4.5:1 → {low}")


@check("RESP-01", "Low", "فيه @media breakpoints (جداول وصفوف inputs بتتحمل شاشة 360px)")
def _():
    n = {f: h.count("@media") for f, h in PAGES.items()}
    expect(sum(n.values()) > 0, f"مفيش أي @media في الصفحات الـ3؛ جدول الطلاب (5 أعمدة) وصف 4 خيارات جنب بعض في محرر الأسئلة هيضيقوا جداً على الموبايل. ولا فيه overflow-x للجداول")


# ======================================================================
#  9) الأداء (آخر حاجة لأنه بيملّا القاعدة ببيانات كتير)
# ======================================================================
@check("PERF-01", "Medium", "زمن تسجيل الدخول (bcrypt) أقل من 600ms")
def _():
    s = student(code="perf-pass"); ts = []
    for _i in range(4):
        t0 = time.perf_counter()
        r = client.post("/login/", json={"phone": s["phone"], "custom_code": "perf-pass"})
        ts.append(time.perf_counter() - t0); expect(r.status_code == 200)
    avg = sum(ts) / len(ts)
    expect(avg < 0.6, f"متوسط {avg*1000:.0f}ms")
    return f"متوسط {avg*1000:.0f}ms للدخول الواحد"


@check("PERF-02", "Low", "الأداء مع بيانات كبيرة (5,000 طالب / 3,000 سؤال / 1,500 إيصال): الزمن أقل من ثانية وحجم الرد أقل من 1MB")
def _():
    with main.SessionLocal() as db:
        db.bulk_insert_mappings(main.StudentDB, [dict(full_name=f"طالب رقم {i}", phone=f"011{i:08d}", custom_code_hash="x" * 70,
                                                       parent_phone="01000000000", email="a@b.c", account_type="online", is_approved=True) for i in range(5000)])
        db.bulk_insert_mappings(main.QuestionDB, [dict(student_name=f"طالب رقم {i % 5000}", question_text="سؤال في الكيمياء " * 10,
                                                        answer_text="🤖 تم استلام سؤالك. سيقوم المستر بالمراجعة والرد التفصيلي قريباً.", needs_teacher=True) for i in range(3000)])
        db.bulk_insert_mappings(main.ReceiptDB, [dict(student_phone=f"011{i:08d}", lecture_id=1, image_path="/uploads/receipt_x.png", status="pending") for i in range(1500)])
        db.commit()
    s = student()
    res = {}
    for name, url, hdr in (("/students/ (أدمن)", "/students/", admin_h()), ("/pending_receipts/ (أدمن)", "/pending_receipts/", admin_h()),
                           ("/questions/ (طالب)", "/questions/", H(s["token"]))):
        t0 = time.perf_counter(); r = client.get(url, headers=hdr)
        res[name] = (time.perf_counter() - t0, len(r.content))
    msg = " | ".join(f"{k}: {v[0]*1000:.0f}ms, {v[1]/1024:.0f}KB" for k, v in res.items())
    slow = [k for k, v in res.items() if v[0] > 1.0 or v[1] > 1_000_000]
    expect(not slow, msg + " ← الرد كبير أو بطيء (مفيش pagination ولا بحث): " + ", ".join(slow))
    return msg


# ----------------------------------------------------------------- runner
def main_run():
    results = []
    print(f"\nتشغيل {len(CHECKS)} اختبار على نسخة مؤقتة: {WORK}\n" + "=" * 78)
    for cid, sev, title, fn in CHECKS:
        t0 = time.perf_counter()
        status, detail = "PASS", ""
        try:
            note = fn()
            if isinstance(note, str):
                detail = note
        except Fail as e:
            status, detail = "FAIL", str(e)
        except Exception as e:  # noqa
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
    print(f"النتيجة: {p} نجح | {len(f)} فشل | {len(e)} خطأ في الاختبار نفسه | من {len(results)}")
    by = {}
    for r in f:
        by.setdefault(r["severity"], []).append(r["id"])
    for sev in sorted(by, key=lambda s: SEV_RANK[s]):
        print(f"  {sev:<9}: {len(by[sev])} → {', '.join(by[sev])}")
    out = os.path.join(APP_DIR, "test_results.json")
    try:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, ensure_ascii=False, indent=2)
        print(f"\nالتقرير الكامل JSON: {out}")
    except OSError:
        pass
    shutil.rmtree(WORK, ignore_errors=True)
    return 1 if (f or e) else 0


@check("UI-4C-01", "Medium", "دعم الوضع الليلي والنهاري (Dark/Light Mode) وحفظ الاختيار في الصفحات الـ3")
def _():
    missing = []
    for f, html in PAGES.items():
        for token in (":root", '[data-theme="dark"]', "albahlas_theme", "toggleTheme", 'id="themeToggleBtn"'):
            if token not in html:
                missing.append(f"{f} ناقص {token}")
    expect(not missing, " | ".join(missing))


@check("UI-4C-02", "Low", "دعم تنسيق الطباعة النظيف (@media print) في لوحة الطالب ولوحة الإدارة")
def _():
    missing = [f for f in ("student.html", "admin.html") if "@media print" not in PAGES[f]]
    expect(not missing, f"ناقص @media print في: {missing}")


@check("AUTH-16", "Medium", "طلب نسيان الباسورد ما يكشفش لو الرقم مسجل")
def _():
    r = client.post("/auth/forgot_password_request", json={"phone": "01099990000"})
    expect(r.status_code == 200, f"رقم مش مسجل رجع {r.status_code}")


@check("UP-07", "Medium", "رفض رفع صورة أكبر من 5 ميجا في المنتدى (413)")
def _():
    import io
    s = student()
    big_png = b"\x89PNG\r\n\x1a\n" + (b"0" * (6 * 1024 * 1024))
    r = client.post(
        "/ask_question/",
        headers=H(s["token"]),
        data={"question_text": "سؤال بصورة كبيرة"},
        files={"image": ("big.png", io.BytesIO(big_png), "image/png")},
    )
    expect(r.status_code == 413, f"المتوقع 413 لكن رجع {r.status_code}")


@check("FM-04", "Low", "منع سبام المنتدى عند إرسال أسئلة متتالية بسرعة (429)")
def _():
    s = student()
    codes = [
        client.post("/ask_question/", headers=H(s["token"]), data={"question_text": f"اختبار سبام {i}"}).status_code
        for i in range(8)
    ]
    expect(429 in codes, f"لم يتم تفعيل حد سبام المنتدى: {codes}")


if __name__ == "__main__":
    sys.exit(main_run())