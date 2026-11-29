import logging


from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends, status, Request, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, Boolean, Text, UniqueConstraint, inspect, text, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from jose import JWTError, jwt
from datetime import datetime, timedelta, timezone
from collections import defaultdict
import base64, bcrypt, hashlib, requests, re, os, shutil, random, string, secrets, json, uuid, time, threading, sqlite3, logging, csv, io
import tempfile
from typing import Optional, Dict, List
from dotenv import load_dotenv
from pypdf import PdfReader, PdfWriter
from pypdf.errors import PdfReadError

load_dotenv()
logger = logging.getLogger("albahlas_lms")

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
ADMIN_CHAT_ID = os.getenv("ADMIN_CHAT_ID")
GEMINI_API_KEY = (os.getenv("GEMINI_API_KEY") or "").strip()

RAW_SECRET_KEY = os.getenv("SECRET_KEY", "")
if not RAW_SECRET_KEY or len(RAW_SECRET_KEY.strip()) < 32:
    if os.getenv("ALLOW_EPHEMERAL_SECRET") == "1":
        logging.warning("SECRET_KEY missing; generating ephemeral key (dev only).")
        SECRET_KEY = secrets.token_hex(32)
    else:
        raise RuntimeError("SECRET_KEY must be set (32+ chars). Use ALLOW_EPHEMERAL_SECRET=1 for local dev only.")
else:
    SECRET_KEY = RAW_SECRET_KEY.strip()

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7

VALID_GRADES = ("10", "11", "12")
GRADE_LABELS = {
    "10": "الصف الأول الثانوي",
    "11": "الصف الثاني الثانوي",
    "12": "الصف الثالث الثانوي",
}

ALLOWED_LECTURE_EXTS = {
    ".pdf", ".png", ".jpg", ".jpeg", ".webp",
    ".mp4", ".webm", ".mp3", ".wav", ".m4a",
    ".doc", ".docx", ".ppt", ".pptx", ".xls", ".xlsx", ".zip"
}

VALID_BLOCK_TYPES = ("video", "pdf", "image", "text", "audio", "quiz", "assignment", "download", "live", "link")
VALID_UNLOCK_RULES = ("immediate", "after_prev", "after_quiz")
VALID_QUESTION_TYPES = ("mcq", "true_false", "short_answer", "essay")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def notify_admin_telegram(message: str):
    if not TELEGRAM_BOT_TOKEN or not ADMIN_CHAT_ID:
        return
    def _send():
        try:
            requests.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                json={"chat_id": ADMIN_CHAT_ID, "text": message},
                timeout=4,
            )
        except Exception:
            pass
    threading.Thread(target=_send, daemon=True).start()

def normalize_grade(grade_val: Optional[str], allow_all: bool = False) -> Optional[str]:
    if grade_val is None or str(grade_val).strip() == "":
        return None if allow_all else "12"
    cleaned = str(grade_val).strip()
    if allow_all and cleaned.lower() == "all":
        return None
    if cleaned not in VALID_GRADES:
        raise HTTPException(status_code=400, detail="الصف الدراسي غير صالح (يجب اختيار أولى أو تانية أو تالتة ثانوي)")
    return cleaned

def verify_password(plain_password, hashed_password):
    password = str(plain_password).encode("utf-8")
    if hashed_password.startswith("bcrypt-sha256$"):
        digest = base64.b64encode(hashlib.sha256(password).digest())
        encoded_hash = hashed_password[len("bcrypt-sha256$"):].encode("ascii")
        return bcrypt.checkpw(digest, encoded_hash)

    legacy_password = password[:70].decode("utf-8", "ignore").encode("utf-8")
    return bcrypt.checkpw(legacy_password, hashed_password.encode("ascii")) or bcrypt.checkpw(
        password[:72], hashed_password.encode("ascii")
    )

def get_password_hash(password):
    password_bytes = str(password).encode("utf-8")
    digest = base64.b64encode(hashlib.sha256(password_bytes).digest())
    hashed_password = bcrypt.hashpw(digest, bcrypt.gensalt())
    return f"bcrypt-sha256${hashed_password.decode('ascii')}"

def create_access_token(data: dict):
    to_encode = data.copy()
    if to_encode.get("role") == "admin" and "tv" not in to_encode:
        to_encode["tv"] = get_admin_token_version()
    to_encode.update({"exp": datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.getenv("DATA_DIR") or BASE_DIR
os.makedirs(DATA_DIR, exist_ok=True)

from sqlalchemy import event
from sqlalchemy.pool import NullPool

DB_PATH = os.path.join(DATA_DIR, "albahlas_lms.db")
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
SQLALCHEMY_DATABASE_URL = DATABASE_URL or f"sqlite:///{DB_PATH}"

if SQLALCHEMY_DATABASE_URL.startswith("sqlite"):
    engine = create_engine(
        SQLALCHEMY_DATABASE_URL,
        connect_args={"check_same_thread": False, "timeout": 30},
        poolclass=NullPool,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute("PRAGMA busy_timeout=30000;")
        cursor.execute("PRAGMA cache_size=-32000;")
        cursor.execute("PRAGMA temp_store=MEMORY;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()
else:
    engine = create_engine(
        SQLALCHEMY_DATABASE_URL,
        pool_size=30,
        max_overflow=50,
        pool_timeout=30,
        pool_recycle=1800,
        pool_pre_ping=True,
    )

import hashlib

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_admin_token_version() -> int:
    u = globals().get("ADMIN_USERNAME") or os.getenv("ADMIN_USERNAME", "admin")
    p = globals().get("ADMIN_PASSWORD") or os.getenv("ADMIN_PASSWORD", "")
    v = os.getenv("ADMIN_TOKEN_VERSION", "1")
    digest = hashlib.sha256(f"{u}:{p}:{v}".encode("utf-8")).hexdigest()[:8]
    return int(digest, 16)

ADMIN_TOKEN_VERSION = get_admin_token_version()

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("purpose") is not None:
            raise HTTPException(status_code=401, detail="نوع التوكن غير صالح")
        phone: str = payload.get("sub")
        role: str = payload.get("role")
        if phone is None:
            raise HTTPException(status_code=401, detail="التوكن غير صالح")
        return {"phone": phone, "role": role, "tv": payload.get("tv")}
    except JWTError:
        raise HTTPException(status_code=401, detail="التوكن غير صالح أو منتهي")
def get_user_from_header_or_query(request: Request, token: Optional[str] = Query(None)):
    auth_header = request.headers.get("Authorization", "")
    raw_token = auth_header.replace("Bearer ", "") if auth_header.startswith("Bearer ") else token
    if not raw_token:
        raise HTTPException(status_code=401, detail="غير مصرح")
    return get_current_user(raw_token)

def get_current_admin(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="صلاحيات إدارة فقط")
    token_tv = current_user.get("tv")
    if token_tv is None or int(token_tv) != get_admin_token_version():
        raise HTTPException(status_code=401, detail="انتهت صلاحية جلسة الإدارة، يرجى تسجيل الدخول مرة أخرى")
    return current_user

def get_current_student(current_user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user["role"] != "student":
        raise HTTPException(status_code=403, detail="صلاحيات طالب فقط")
    student = db.query(StudentDB).filter(StudentDB.phone == current_user["phone"]).first()
    if not student or not student.is_approved:
        raise HTTPException(status_code=403, detail="حسابك موقوف أو قيد المراجعة")
    current_tv = int(getattr(student, "token_version", 0) or 0)
    token_tv = current_user.get("tv")
    if (token_tv is not None and int(token_tv) != current_tv) or (token_tv is None and current_tv > 0):
        raise HTTPException(status_code=401, detail="انتهت صلاحية الجلسة بعد تغيير كلمة المرور، يرجى تسجيل الدخول")
    return {
        "phone": student.phone,
        "role": "student",
        "grade": student.grade or "12",
        "full_name": student.full_name,
        "avatar_path": student.avatar_path or "",
    }

class SubjectDB(Base):
    __tablename__ = "subjects"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    grade = Column(String, default="12", index=True)
    description = Column(String, default="")
    is_active = Column(Boolean, default=True)

class StudentDB(Base):
    __tablename__ = "students"
    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String, index=True)
    phone = Column(String, unique=True, index=True)
    custom_code_hash = Column(String)
    parent_phone = Column(String)
    email = Column(String, nullable=True)
    account_type = Column(String, default="center")
    grade = Column(String, default="12", index=True)
    views_count = Column(Integer, default=0)
    is_approved = Column(Boolean, default=False)
    avatar_path = Column(String, default="")
    token_version = Column(Integer, default=0)
class LectureDB(Base):
    __tablename__ = "lectures"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    description = Column(String)
    price = Column(Integer)
    item_type = Column(String, default="video")
    grade = Column(String, default="12", index=True)
    subject_id = Column(Integer, nullable=True, index=True)
    unit_name = Column(String, default="الوحدة الأولى")
    file_path_or_url = Column(String)
    status = Column(String, default="published")

class LectureBlockDB(Base):
    __tablename__ = "lecture_blocks"
    id = Column(Integer, primary_key=True, index=True)
    lecture_id = Column(Integer, index=True)
    order_index = Column(Integer, default=0, index=True)
    block_type = Column(String, default="video")
    title = Column(String)
    instructions = Column(Text, default="")
    content_ref = Column(Text, default="")
    quiz_id = Column(Integer, nullable=True)
    is_required = Column(Boolean, default=True)
    status = Column(String, default="published")
    duration_minutes = Column(Integer, default=0)
    unlock_rule = Column(String, default="immediate")
    available_from = Column(Integer, default=0)
    available_until = Column(Integer, default=0)

class BlockProgressDB(Base):
    __tablename__ = "block_progress"
    id = Column(Integer, primary_key=True, index=True)
    student_phone = Column(String, index=True)
    lecture_id = Column(Integer, index=True)
    block_id = Column(Integer, index=True)
    status = Column(String, default="not_started")
    last_position_seconds = Column(Integer, default=0)
    updated_at = Column(Integer, default=0)
    __table_args__ = (UniqueConstraint("student_phone", "block_id", name="uq_student_block_progress"),)

class AssignmentSubmissionDB(Base):
    __tablename__ = "assignment_submissions"
    id = Column(Integer, primary_key=True, index=True)
    student_phone = Column(String, index=True)
    student_name = Column(String, default="")
    lecture_id = Column(Integer, index=True)
    block_id = Column(Integer, index=True)
    text_answer = Column(Text, default="")
    file_path = Column(String, default="")
    status = Column(String, default="submitted")  # submitted / graded / returned
    score = Column(String, default="")
    teacher_feedback = Column(Text, default="")
    submitted_at = Column(Integer, default=0)
    graded_at = Column(Integer, default=0)

class AnnouncementDB(Base):
    __tablename__ = "announcements"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    body = Column(Text)
    grade = Column(String, default="all", index=True)  # all, 10, 11, 12
    is_pinned = Column(Boolean, default=False)
    created_at = Column(Integer, default=0)

class BundleDB(Base):
    __tablename__ = "bundles"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    description = Column(Text, default="")
    price = Column(Integer, default=0)
    grade = Column(String, default="12", index=True)
    subject_id = Column(Integer, nullable=True, index=True)
    is_active = Column(Boolean, default=True)

class BundleLectureDB(Base):
    __tablename__ = "bundle_lectures"
    id = Column(Integer, primary_key=True, index=True)
    bundle_id = Column(Integer, index=True)
    lecture_id = Column(Integer, index=True)
    __table_args__ = (UniqueConstraint("bundle_id", "lecture_id", name="uq_bundle_lecture"),)

class BundleCodeDB(Base):
    __tablename__ = "bundle_codes"
    id = Column(Integer, primary_key=True, index=True)
    code = Column(String, unique=True, index=True)
    bundle_id = Column(Integer, index=True)
    is_used = Column(Boolean, default=False)
    used_by = Column(String, nullable=True)

class NotificationDB(Base):
    __tablename__ = "notifications"
    id = Column(Integer, primary_key=True, index=True)
    student_phone = Column(String, index=True)
    title = Column(String)
    body = Column(Text)
    notif_type = Column(String, default="info")
    is_read = Column(Boolean, default=False, index=True)
    created_at = Column(Integer, default=0)

class LectureAccessDB(Base):
    __tablename__ = "lecture_access"
    id = Column(Integer, primary_key=True, index=True)
    student_phone = Column(String, index=True)
    lecture_id = Column(Integer, index=True)
    expires_at = Column(Integer, default=0)
    granted_by = Column(String, default="system")

class LectureProgressDB(Base):
    __tablename__ = "lecture_progress"
    id = Column(Integer, primary_key=True, index=True)
    student_phone = Column(String, index=True)
    lecture_id = Column(Integer, index=True)
    is_completed = Column(Boolean, default=False)
    last_position_seconds = Column(Integer, default=0)
    updated_at = Column(Integer, default=0)
    __table_args__ = (UniqueConstraint("student_phone", "lecture_id", name="uq_student_lecture_progress"),)

class FavoriteLectureDB(Base):
    __tablename__ = "favorite_lectures"
    id = Column(Integer, primary_key=True, index=True)
    student_phone = Column(String, index=True)
    lecture_id = Column(Integer, index=True)
    __table_args__ = (UniqueConstraint("student_phone", "lecture_id", name="uq_student_favorite_lecture"),)

class CenterCodeDB(Base):
    __tablename__ = "center_codes"
    id = Column(Integer, primary_key=True, index=True)
    code = Column(String, unique=True, index=True)
    lecture_id = Column(Integer)
    is_used = Column(Boolean, default=False)
    used_by = Column(String, nullable=True)

class ReceiptDB(Base):
    __tablename__ = "receipts"
    id = Column(Integer, primary_key=True, index=True)
    student_phone = Column(String)
    lecture_id = Column(Integer, default=0)
    bundle_id = Column(Integer, nullable=True)
    image_path = Column(String)
    status = Column(String, default="pending")

class QuestionDB(Base):
    __tablename__ = "questions"
    id = Column(Integer, primary_key=True, index=True)
    student_name = Column(String)
    student_phone = Column(String, default="", index=True)
    grade = Column(String, default="12", index=True)
    question_text = Column(Text)
    image_path = Column(String, nullable=True)
    answer_text = Column(Text, default="")
    needs_teacher = Column(Boolean, default=True)

class QuizDB(Base):
    __tablename__ = "quizzes"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    price = Column(Integer, default=0)
    duration_minutes = Column(Integer, default=15)
    grade = Column(String, default="12", index=True)
    subject_id = Column(Integer, nullable=True, index=True)
    unit_name = Column(String, default="عام")
    quiz_type = Column(String, default="exam")
    is_published = Column(Boolean, default=False)
    pass_mark = Column(Integer, default=50)
    shuffle_questions = Column(Boolean, default=False)
    due_date = Column(Integer, default=0)

class QuizQuestionDB(Base):
    __tablename__ = "quiz_questions"
    id = Column(Integer, primary_key=True, index=True)
    quiz_id = Column(Integer)
    question_type = Column(String, default="mcq")
    question_text = Column(String)
    image_path = Column(String, nullable=True)
    option_1 = Column(String, default="")
    option_2 = Column(String, default="")
    option_3 = Column(String, default="")
    option_4 = Column(String, default="")
    correct_option = Column(Integer, default=1)
    model_answer = Column(Text, default="")
    explanation = Column(Text, default="")
    marks = Column(Integer, default=1)

class QuestionBankDB(Base):
    __tablename__ = "question_bank"
    id = Column(Integer, primary_key=True, index=True)
    grade = Column(String, default="12", index=True)
    subject_id = Column(Integer, nullable=True, index=True)
    unit_name = Column(String, default="عام")
    difficulty = Column(String, default="medium")
    question_type = Column(String, default="mcq")
    question_text = Column(Text)
    option_1 = Column(String, default="")
    option_2 = Column(String, default="")
    option_3 = Column(String, default="")
    option_4 = Column(String, default="")
    correct_option = Column(Integer, default=1)
    model_answer = Column(Text, default="")
    explanation = Column(Text, default="")
    marks = Column(Integer, default=1)

class QuizAttemptDB(Base):
    __tablename__ = "quiz_attempts"
    id = Column(Integer, primary_key=True, index=True)
    student_phone = Column(String, index=True)
    quiz_id = Column(Integer, index=True)
    started_at = Column(Integer)
    draft_answers = Column(Text, default="{}")

class GradeDB(Base):
    __tablename__ = "grades"
    id = Column(Integer, primary_key=True, index=True)
    student_name = Column(String)
    student_phone = Column(String)
    quiz_id = Column(Integer, nullable=True)
    quiz_title = Column(String)
    score = Column(String)
    details = Column(Text, default="[]")
    needs_grading = Column(Boolean, default=False)
    is_late = Column(Boolean, default=False)
    __table_args__ = (UniqueConstraint("student_phone", "quiz_id", name="uq_student_quiz_grade"),)

class AuditLogDB(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    actor = Column(String, default="admin")
    action = Column(String)
    target = Column(String, default="")
    details = Column(Text, default="")
    created_at = Column(Integer, default=0)

class PasswordResetRequestDB(Base):
    __tablename__ = "password_reset_requests"
    id = Column(Integer, primary_key=True, index=True)
    student_id = Column(Integer, index=True)
    phone = Column(String, index=True)
    student_name = Column(String, default="")
    status = Column(String, default="pending")  # pending / resolved
    created_at = Column(String, default="")

Base.metadata.create_all(bind=engine)

INITIAL_BANK_SEED = [
    ("الكيمياء العامة", "easy", "ما السمة الإلكترونية المميزة للعناصر الانتقالية؟", ("وجود مستوى s غير مكتمل فقط", "وجود مستوى d غير مكتمل في الذرة أو أحد أيوناتها", "امتلاء جميع مستويات d", "وجود إلكترون واحد في مستوى p فقط"), 2),
    ("الكيمياء العامة", "medium", "ما عدد تأكسد المنجنيز في KMnO₄؟", ("+2", "+4", "+6", "+7"), 4),
    ("الكيمياء العامة", "medium", "ما تأثير العامل الحفاز على نظام عند الاتزان؟", ("يزيد ثابت الاتزان", "يزيح الاتزان نحو النواتج", "يسرّع الوصول إلى الاتزان دون تغيير موضعه", "يمنع التفاعل العكسي"), 3),
    ("الكيمياء العامة", "easy", "عند الاتزان الكيميائي الديناميكي، ماذا يحدث لسرعتي التفاعلين؟", ("تتساوى سرعة التفاعل الأمامي والعكسي", "تنعدم السرعتان", "تكون سرعة الأمامي أكبر دائماً", "تتوقف حركة الجزيئات"), 1),
    ("الكيمياء العامة", "easy", "للتفاعل N₂ + 3H₂ ⇌ 2NH₃، ما أثر زيادة الضغط؟", ("ينزاح نحو المتفاعلات", "ينزاح نحو النواتج", "لا يتغير موضع الاتزان", "يتوقف التفاعل"), 2),
    ("الكيمياء العامة", "easy", "ماذا يحدث عند زيادة تركيز أحد المتفاعلات في نظام متزن؟", ("ينزاح الاتزان لاستهلاك جزء من المتفاعل المضاف", "ينزاح دائماً نحو المتفاعلات", "تنعدم سرعة التفاعل الأمامي", "يتغير ثابت الاتزان عند ثبوت الحرارة"), 1),
    ("الكيمياء العامة", "medium", "إذا كان التفاعل الأمامي ماصاً للحرارة، فإلى أي اتجاه ينزاح الاتزان عند رفع الحرارة؟", ("نحو المتفاعلات", "نحو النواتج", "لا يتأثر", "يتوقف التفاعل الأمامي"), 2),
    ("الكيمياء العامة", "medium", "أي عامل يغيّر قيمة ثابت الاتزان K لتفاعل معين؟", ("إضافة عامل حفاز", "تغيير الضغط فقط", "تغيير درجة الحرارة", "إضافة مادة صلبة نقية"), 3),
    ("الكيمياء العامة", "easy", "ما المقصود بالإلكتروليت الضعيف؟", ("مادة تتأين كلياً", "مادة تتأين جزئياً", "مادة لا تذوب مطلقاً", "مادة لا تحتوي على أيونات"), 2),
    ("الكيمياء العامة", "easy", "ما قيمة pH لمحلول حمضي مائي عند 25°C؟", ("أكبر من 7", "تساوي 7 دائماً", "أقل من 7", "تساوي 14 دائماً"), 3),
    ("الكيمياء العامة", "easy", "ما تعريف الأكسدة وفق انتقال الإلكترونات؟", ("اكتساب إلكترونات", "فقد إلكترونات", "اكتساب بروتونات فقط", "فقد نيوترونات"), 2),
    ("الكيمياء العامة", "easy", "ما العملية التي تحدث عند المهبط في الخلايا الكهروكيميائية؟", ("الأكسدة", "الاختزال", "التعادل فقط", "لا يحدث تفاعل"), 2),
    ("الكيمياء العامة", "medium", "ما التحول الأساسي للطاقة في الخلية الجلفانية؟", ("كهربائية إلى كيميائية في تفاعل تلقائي", "كيميائية إلى كهربائية في تفاعل تلقائي", "ضوئية إلى حرارية فقط", "نووية إلى كيميائية"), 2),
    ("الكيمياء العامة", "medium", "ما الوظيفة الأساسية للقنطرة الملحية في الخلية الجلفانية؟", ("منع انتقال الأيونات", "إكمال الدائرة والمحافظة على التعادل الكهربائي", "زيادة كتلة القطبين", "رفع حرارة المحلول"), 2),
    ("الكيمياء العامة", "easy", "يمر تيار شدته 2 A لمدة 5 s. ما مقدار الشحنة؟", ("0.4 C", "2.5 C", "7 C", "10 C"), 4),
    ("الكيمياء العامة", "medium", "ما شحنة المهبط في خلية التحليل الكهربائي؟", ("موجبة", "سالبة", "متعادلة دائماً", "تتغير دورياً"), 2),
    ("الكيمياء العامة", "medium", "إلى أي قطب قياسي تُنسب جهود الاختزال القياسية؟", ("قطب النحاس", "قطب الهيدروجين القياسي", "قطب الزنك", "قطب الكربون"), 2),
    ("الكيمياء العامة", "medium", "في التفاعل Fe³⁺ + e⁻ → Fe²⁺، ماذا يحدث لأيون الحديد؟", ("يتأكسد ويزداد عدد تأكسده", "يُختزل ويقل عدد تأكسده", "يتعادل دون انتقال إلكترونات", "يفقد إلكترونين"), 2),
    ("الكيمياء العامة", "hard", "ما أثر سحب NH₃ من خليط الاتزان N₂ + 3H₂ ⇌ 2NH₃؟", ("ينزاح نحو تكوين مزيد من NH₃", "ينزاح نحو N₂ وH₂", "لا يحدث تغير", "تتوقف سرعة التفاعل الأمامي"), 1),
    ("الكيمياء العامة", "hard", "ما وصف العامل المؤكسد في تفاعل أكسدة واختزال؟", ("يفقد إلكترونات ويتأكسد", "يكتسب إلكترونات ويُختزل", "لا يتغير عدد تأكسده", "يمنع انتقال الإلكترونات"), 2),
    ("الكيمياء العضوية", "easy", "ما الصيغة العامة للألكانات المفتوحة؟", ("CₙH₂ₙ", "CₙH₂ₙ₊₂", "CₙH₂ₙ₋₂", "CₙHₙ"), 2),
    ("الكيمياء العضوية", "easy", "ما الصيغة العامة للألكينات المفتوحة ذات رابطة مزدوجة واحدة؟", ("CₙH₂ₙ₊₂", "CₙH₂ₙ", "CₙH₂ₙ₋₂", "CₙH₂ₙ₊₁OH"), 2),
    ("الكيمياء العضوية", "easy", "ما المجموعة الوظيفية المميزة للكحولات؟", ("–COOH", "–CHO", "–OH", "–COO–"), 3),
    ("الكيمياء العضوية", "easy", "ما المجموعة الوظيفية المميزة للألدهيدات؟", ("–CHO", "–COOH", "–OH", "–O–"), 1),
    ("الكيمياء العضوية", "medium", "أي صيغة تمثل مجموعة الكيتون؟", ("R–CHO", "R–CO–R′", "R–COOH", "R–OH"), 2),
    ("الكيمياء العضوية", "easy", "ما المجموعة الوظيفية للأحماض الكربوكسيلية؟", ("–COOH", "–CHO", "–CO–", "–NH₂"), 1),
    ("الكيمياء العضوية", "easy", "ما الصيغة الجزيئية للإيثانول؟", ("CH₃OH", "C₂H₅OH", "C₃H₇OH", "C₂H₄"), 2),
    ("الكيمياء العضوية", "medium", "ماذا يحدث للون ماء البروم عند تفاعله مع الإيثين؟", ("يبقى ثابتاً", "يزول لحدوث تفاعل إضافة", "يتكون راسب أبيض", "ينطلق الهيدروجين فقط"), 2),
    ("الكيمياء العضوية", "medium", "ما نوع تفاعل الميثان مع الكلور في وجود الضوء؟", ("إضافة", "استبدال", "بلمرة", "أسترة"), 2),
    ("الكيمياء العضوية", "easy", "ما ناتجا الاحتراق التام لهيدروكربون بكمية كافية من الأكسجين؟", ("الكربون والهيدروجين", "أول أكسيد الكربون والهيدروجين", "ثاني أكسيد الكربون والماء", "الميثان والأكسجين"), 3),
    ("الكيمياء العضوية", "medium", "بماذا يختلف كل عضوين متتاليين في سلسلة متجانسة؟", ("ذرة أكسجين", "مجموعة CH₂", "ذرتا نيتروجين", "مجموعة CO"), 2),
    ("الكيمياء العضوية", "medium", "أي عبارة تصف المتماكبات البنائية؟", ("صيغ جزيئية مختلفة وبناء واحد", "الصيغة الجزيئية نفسها وترتيب بنائي مختلف", "خواص متطابقة دائماً", "عناصر مختلفة دائماً"), 2),
    ("الكيمياء العضوية", "easy", "ما الصيغة الجزيئية للبروبين؟", ("C₃H₈", "C₃H₆", "C₃H₄", "C₂H₆"), 2),
    ("الكيمياء العضوية", "easy", "ما الصيغة العامة للألكاينات المفتوحة ذات رابطة ثلاثية واحدة؟", ("CₙH₂ₙ₊₂", "CₙH₂ₙ", "CₙH₂ₙ₋₂", "CₙHₙ₊₂"), 3),
    ("الكيمياء العضوية", "medium", "ما نوع البلمرة التي تتحول بها جزيئات الإيثين إلى بولي إيثين؟", ("بلمرة إضافة", "بلمرة تكاثف مع خروج ماء", "أسترة", "تكسير حراري"), 1),
    ("الكيمياء العضوية", "easy", "ما ناتجا الاحتراق التام للإيثانول؟", ("ثاني أكسيد الكربون والماء", "الكربون والهيدروجين", "الإيثين والأكسجين", "الميثان وأول أكسيد الكربون فقط"), 1),
    ("الكيمياء العضوية", "medium", "ما الناتج العضوي المتوقع من أكسدة الإيثانول أكسدة جزئية مضبوطة؟", ("إيثانال", "إيثان", "إيثين", "حمض الإيثانويك مباشرة في كل الظروف"), 1),
    ("الكيمياء العضوية", "hard", "كم متماكباً بنائياً للألكان ذي الصيغة C₄H₁₀؟", ("متماكب واحد", "متماكبان", "ثلاثة متماكبات", "أربعة متماكبات"), 2),
    ("الكيمياء العضوية", "medium", "ما الصيغة الجزيئية للبنزين؟", ("C₆H₁₂", "C₆H₆", "C₆H₁₄", "C₅H₆"), 2),
    ("الكيمياء العضوية", "medium", "ما المجموعة الوظيفية الموجودة في الإستر؟", ("–COO–", "–CHO", "–OH فقط", "–NH₂"), 1),
]

def run_safe_migrations():
    inspector = inspect(engine)
    target_tables = ("students", "lectures", "quizzes", "questions")
    with engine.begin() as conn:
        for tbl in target_tables:
            if inspector.has_table(tbl):
                cols = [c["name"] for c in inspector.get_columns(tbl)]
                if "grade" not in cols:
                    conn.execute(text(f"ALTER TABLE {tbl} ADD COLUMN grade VARCHAR DEFAULT '12'"))
                conn.execute(text(f"UPDATE {tbl} SET grade = '12' WHERE grade IS NULL OR grade = ''"))

        if inspector.has_table("students"):
            st_cols = [c["name"] for c in inspector.get_columns("students")]
            if "avatar_path" not in st_cols:
                conn.execute(text("ALTER TABLE students ADD COLUMN avatar_path VARCHAR DEFAULT ''"))
            if "token_version" not in st_cols:
                conn.execute(text("ALTER TABLE students ADD COLUMN token_version INTEGER DEFAULT 0"))
            conn.execute(text("UPDATE students SET token_version = 0 WHERE token_version IS NULL"))
        if inspector.has_table("receipts"):
            rec_cols = [c["name"] for c in inspector.get_columns("receipts")]
            if "bundle_id" not in rec_cols:
                conn.execute(text("ALTER TABLE receipts ADD COLUMN bundle_id INTEGER"))

        if inspector.has_table("questions"):
            q_cols = [c["name"] for c in inspector.get_columns("questions")]
            if "student_phone" not in q_cols:
                conn.execute(text("ALTER TABLE questions ADD COLUMN student_phone VARCHAR DEFAULT ''"))

        if inspector.has_table("lectures"):
            lec_cols = [c["name"] for c in inspector.get_columns("lectures")]
            if "subject_id" not in lec_cols:
                conn.execute(text("ALTER TABLE lectures ADD COLUMN subject_id INTEGER"))
            if "unit_name" not in lec_cols:
                conn.execute(text("ALTER TABLE lectures ADD COLUMN unit_name VARCHAR DEFAULT 'الوحدة الأولى'"))
            if "status" not in lec_cols:
                conn.execute(text("ALTER TABLE lectures ADD COLUMN status VARCHAR DEFAULT 'published'"))
            conn.execute(text("UPDATE lectures SET unit_name = 'الوحدة الأولى' WHERE unit_name IS NULL OR unit_name = ''"))
            conn.execute(text("UPDATE lectures SET status = 'published' WHERE status IS NULL OR status = ''"))

        if inspector.has_table("lecture_access"):
            la_cols = [c["name"] for c in inspector.get_columns("lecture_access")]
            if "expires_at" not in la_cols:
                conn.execute(text("ALTER TABLE lecture_access ADD COLUMN expires_at INTEGER DEFAULT 0"))
            if "granted_by" not in la_cols:
                conn.execute(text("ALTER TABLE lecture_access ADD COLUMN granted_by VARCHAR DEFAULT 'system'"))

        if inspector.has_table("quizzes"):
            qz_cols = [c["name"] for c in inspector.get_columns("quizzes")]
            if "subject_id" not in qz_cols:
                conn.execute(text("ALTER TABLE quizzes ADD COLUMN subject_id INTEGER"))
            if "unit_name" not in qz_cols:
                conn.execute(text("ALTER TABLE quizzes ADD COLUMN unit_name VARCHAR DEFAULT 'عام'"))
            if "quiz_type" not in qz_cols:
                conn.execute(text("ALTER TABLE quizzes ADD COLUMN quiz_type VARCHAR DEFAULT 'exam'"))
            if "pass_mark" not in qz_cols:
                conn.execute(text("ALTER TABLE quizzes ADD COLUMN pass_mark INTEGER DEFAULT 50"))
            if "shuffle_questions" not in qz_cols:
                conn.execute(text("ALTER TABLE quizzes ADD COLUMN shuffle_questions BOOLEAN DEFAULT 0"))
            if "due_date" not in qz_cols:
                conn.execute(text("ALTER TABLE quizzes ADD COLUMN due_date INTEGER DEFAULT 0"))
            conn.execute(text("UPDATE quizzes SET unit_name = 'عام' WHERE unit_name IS NULL OR unit_name = ''"))
            conn.execute(text("UPDATE quizzes SET quiz_type = 'exam' WHERE quiz_type IS NULL OR quiz_type = ''"))

        if inspector.has_table("quiz_questions"):
            qq_cols = [c["name"] for c in inspector.get_columns("quiz_questions")]
            if "question_type" not in qq_cols:
                conn.execute(text("ALTER TABLE quiz_questions ADD COLUMN question_type VARCHAR DEFAULT 'mcq'"))
            if "model_answer" not in qq_cols:
                conn.execute(text("ALTER TABLE quiz_questions ADD COLUMN model_answer TEXT DEFAULT ''"))
            if "explanation" not in qq_cols:
                conn.execute(text("ALTER TABLE quiz_questions ADD COLUMN explanation TEXT DEFAULT ''"))
            if "marks" not in qq_cols:
                conn.execute(text("ALTER TABLE quiz_questions ADD COLUMN marks INTEGER DEFAULT 1"))
            conn.execute(text("UPDATE quiz_questions SET question_type = 'mcq' WHERE question_type IS NULL OR question_type = ''"))

        if inspector.has_table("question_bank"):
            qb_cols = [c["name"] for c in inspector.get_columns("question_bank")]
            if "question_type" not in qb_cols:
                conn.execute(text("ALTER TABLE question_bank ADD COLUMN question_type VARCHAR DEFAULT 'mcq'"))
            if "model_answer" not in qb_cols:
                conn.execute(text("ALTER TABLE question_bank ADD COLUMN model_answer TEXT DEFAULT ''"))
            if "explanation" not in qb_cols:
                conn.execute(text("ALTER TABLE question_bank ADD COLUMN explanation TEXT DEFAULT ''"))
            if "marks" not in qb_cols:
                conn.execute(text("ALTER TABLE question_bank ADD COLUMN marks INTEGER DEFAULT 1"))

        if inspector.has_table("quiz_attempts"):
            qa_cols = [c["name"] for c in inspector.get_columns("quiz_attempts")]
            if "draft_answers" not in qa_cols:
                conn.execute(text("ALTER TABLE quiz_attempts ADD COLUMN draft_answers TEXT DEFAULT '{}'"))

        if inspector.has_table("grades"):
            gr_cols = [c["name"] for c in inspector.get_columns("grades")]
            if "needs_grading" not in gr_cols:
                conn.execute(text("ALTER TABLE grades ADD COLUMN needs_grading BOOLEAN DEFAULT 0"))
            if "is_late" not in gr_cols:
                conn.execute(text("ALTER TABLE grades ADD COLUMN is_late BOOLEAN DEFAULT 0"))

    db = SessionLocal()
    try:
        if db.query(SubjectDB).count() == 0:
            for g in VALID_GRADES:
                db.add(SubjectDB(name="الكيمياء", grade=g, description=f"مادة الكيمياء - {GRADE_LABELS[g]}", is_active=True))
            db.commit()

        default_subs = {s.grade: s.id for s in db.query(SubjectDB).all()}
        updated = False
        for lec in db.query(LectureDB).filter(LectureDB.subject_id == None).all():
            lec.subject_id = default_subs.get(lec.grade or "12")
            updated = True
        for qz in db.query(QuizDB).filter(QuizDB.subject_id == None).all():
            qz.subject_id = default_subs.get(qz.grade or "12")
            updated = True
        if updated:
            db.commit()

        if db.query(QuestionBankDB).count() == 0:
            for unit_name, difficulty, question_text, options, correct_option in INITIAL_BANK_SEED:
                db.add(QuestionBankDB(
                    grade="12",
                    subject_id=default_subs.get("12"),
                    unit_name=unit_name,
                    difficulty=difficulty,
                    question_type="mcq",
                    question_text=question_text,
                    option_1=options[0],
                    option_2=options[1],
                    option_3=options[2],
                    option_4=options[3],
                    correct_option=correct_option,
                    explanation=f"الإجابة الصحيحة: {options[correct_option - 1]}.",
                    marks=1,
                ))
            db.commit()
    finally:
        db.close()

run_safe_migrations()

app = FastAPI(title="منصة أستاذ عبد الرحمن زويل", docs_url=None, redoc_url=None, openapi_url=None)

raw_origins = os.getenv("ALLOWED_ORIGINS", "")
ALLOWED_ORIGINS = [o.strip() for o in raw_origins.split(",") if o.strip()] or [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

UPLOADS_DIR = os.path.join(DATA_DIR, "uploads")
BACKUPS_DIR = os.path.join(DATA_DIR, "backups")
os.makedirs(UPLOADS_DIR, exist_ok=True)
os.makedirs(BACKUPS_DIR, exist_ok=True)

LOGIN_ATTEMPTS = defaultdict(list)
AI_TUTOR_USAGE = defaultdict(list)
SUBMIT_LOCK = threading.Lock()
BACKUP_LOCK = threading.Lock()
MAX_BACKUP_FILES = 7

def log_audit(db: Session, action: str, target: str = "", details: str = "", actor: str = "admin"):
    db.add(AuditLogDB(
        actor=actor,
        action=action,
        target=target,
        details=details,
        created_at=int(time.time()),
    ))

def cleanup_old_backups(max_keep: int = MAX_BACKUP_FILES):
    if not os.path.isdir(BACKUPS_DIR):
        return
    files = [
        os.path.join(BACKUPS_DIR, fn)
        for fn in os.listdir(BACKUPS_DIR)
        if fn.endswith(".db") and os.path.isfile(os.path.join(BACKUPS_DIR, fn))
    ]
    files.sort(key=lambda p: (os.path.getmtime(p), p), reverse=True)
    for old_path in files[max_keep:]:
        try:
            os.remove(old_path)
        except OSError:
            pass

def create_sqlite_backup(prefix: str = "manual") -> str:
    with BACKUP_LOCK:
        os.makedirs(BACKUPS_DIR, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        backup_filename = f"albahlas_backup_{prefix}_{stamp}.db"
        backup_path = os.path.join(BACKUPS_DIR, backup_filename)
        src_conn = sqlite3.connect(DB_PATH)
        dst_conn = sqlite3.connect(backup_path)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        cleanup_old_backups(MAX_BACKUP_FILES)
        return backup_path

def ensure_daily_backup():
    today_tag = datetime.now(timezone.utc).strftime("%Y%m%d")
    if os.path.isdir(BACKUPS_DIR):
        existing_today = [
            fn for fn in os.listdir(BACKUPS_DIR)
            if fn.startswith(f"albahlas_backup_daily_{today_tag}") and fn.endswith(".db")
        ]
        if existing_today:
            cleanup_old_backups(MAX_BACKUP_FILES)
            return
    create_sqlite_backup(prefix="daily")

def _daily_backup_worker():
    while True:
        try:
            ensure_daily_backup()
        except Exception as exc:
            logger.error("Daily backup failed: %s", exc)
        time.sleep(6 * 3600)

@app.on_event("startup")
def start_backup_scheduler():
    t = threading.Thread(target=_daily_backup_worker, name="daily-sqlite-backup", daemon=True)
    t.start()

def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def save_upload_limited(upload, dest_path: str, max_bytes: int):
    written = 0
    try:
        with open(dest_path, "wb") as out:
            while True:
                chunk = upload.file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"حجم الملف كبير جداً (الحد الأقصى {max_bytes // (1024 * 1024)} ميجا)"
                    )
                out.write(chunk)
    except Exception:
        if os.path.exists(dest_path):
            os.remove(dest_path)
        raise


def record_audit_log(db=None, action: str = "", details: str = "", request: Request = None):
    own_session = None
    try:
        session = db
        if session is None and "SessionLocal" in globals():
            own_session = SessionLocal()
            session = own_session
        if session is None:
            return
        model_cls = globals().get("AuditLogDB") or globals().get("AuditLog")
        if not model_cls:
            return
        cols = set(getattr(model_cls, "__table__").columns.keys()) if hasattr(model_cls, "__table__") else set()
        kwargs = {}
        if "action" in cols: kwargs["action"] = action
        if "details" in cols: kwargs["details"] = str(details)[:500]
        if "detail" in cols: kwargs["detail"] = str(details)[:500]
        if "description" in cols: kwargs["description"] = str(details)[:500]
        if "admin" in cols: kwargs["admin"] = "admin"
        if "username" in cols: kwargs["username"] = "admin"
        if "user" in cols: kwargs["user"] = "admin"
        if "ip_address" in cols: kwargs["ip_address"] = get_client_ip(request) if request else "system"
        if "ip" in cols: kwargs["ip"] = get_client_ip(request) if request else "system"
        session.add(model_cls(**kwargs))
        session.commit()
    except Exception:
        try:
            if own_session: own_session.rollback()
            elif db: db.rollback()
        except Exception:
            pass
    finally:
        if own_session:
            try: own_session.close()
            except Exception: pass


def check_rate_limit(key: str, max_attempts: int = 5, window_sec: int = 60):
    if len(LOGIN_ATTEMPTS) > 5000:
        _now_clean = time.time()
        for _k in [k for k, v in list(LOGIN_ATTEMPTS.items()) if not v or _now_clean - v[-1] > 900]:
            LOGIN_ATTEMPTS.pop(_k, None)
    now = time.time()
    LOGIN_ATTEMPTS[key] = [t for t in LOGIN_ATTEMPTS[key] if now - t < window_sec]
    if len(LOGIN_ATTEMPTS[key]) >= max_attempts:
        raise HTTPException(status_code=429, detail="محاولات دخول كثيرة جداً، انتظر دقيقة ثم حاول مجدداً")
    LOGIN_ATTEMPTS[key].append(now)

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self' 'unsafe-inline' https://www.youtube.com https://www.youtube-nocookie.com https://cdn.jsdelivr.net https://fonts.googleapis.com https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "frame-src https://www.youtube.com https://www.youtube-nocookie.com https://drive.google.com; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    return response

from fastapi.responses import Response

@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(status_code=204)
def generate_random_code(length=8):
    return ''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(length))

def generate_safe_filename(original_filename):
    ext = os.path.splitext(original_filename)[1].lower()
    return f"{uuid.uuid4().hex}{ext}"

def create_student_notification(db: Session, student_phone: str, title: str, body: str, notif_type: str = "info"):
    if not student_phone:
        return
    db.add(NotificationDB(
        student_phone=student_phone,
        title=title,
        body=body,
        notif_type=notif_type,
        is_read=False,
        created_at=int(time.time()),
    ))

def has_valid_lecture_access(db: Session, student_phone: str, lec: LectureDB) -> bool:
    if (lec.status or "published") != "published":
        return False
    if lec.price == 0:
        return True
    now_ts = int(time.time())
    access = db.query(LectureAccessDB).filter_by(student_phone=student_phone, lecture_id=lec.id).first()
    if not access:
        return False
    if access.expires_at and access.expires_at > 0 and now_ts > access.expires_at:
        return False
    return True

def grant_lecture_access_record(db: Session, student_phone: str, lecture_id: int, duration_days: int = 0, granted_by: str = "system"):
    now_ts = int(time.time())
    exp_ts = (now_ts + duration_days * 86400) if duration_days and duration_days > 0 else 0
    existing = db.query(LectureAccessDB).filter_by(student_phone=student_phone, lecture_id=lecture_id).first()
    if existing:
        existing.expires_at = exp_ts
        existing.granted_by = granted_by
    else:
        db.add(LectureAccessDB(
            student_phone=student_phone,
            lecture_id=lecture_id,
            expires_at=exp_ts,
            granted_by=granted_by,
        ))

def grant_bundle_access(db: Session, student_phone: str, bundle_id: int, duration_days: int = 0, granted_by: str = "bundle") -> int:
    mappings = db.query(BundleLectureDB).filter_by(bundle_id=bundle_id).all()
    valid_lec_ids = {l.id for l in db.query(LectureDB.id).all()}
    added = 0
    for m in mappings:
        if m.lecture_id in valid_lec_ids:
            grant_lecture_access_record(db, student_phone, m.lecture_id, duration_days=duration_days, granted_by=granted_by)
            added += 1
    return added

def resolve_subject(db: Session, grade: str, subject_id: Optional[int]) -> Optional[SubjectDB]:
    if subject_id is not None:
        sub = db.query(SubjectDB).filter_by(id=subject_id).first()
        if not sub:
            raise HTTPException(status_code=404, detail="المادة الدراسية غير موجودة")
        if (sub.grade or "12") != grade:
            raise HTTPException(status_code=400, detail="المادة المختارة لا تتبع هذا الصف الدراسي")
        return sub
    return db.query(SubjectDB).filter_by(grade=grade, is_active=True).first()

def compute_student_progress(db: Session, phone: str, grade: str) -> dict:
    grade_lecs = db.query(LectureDB).filter(LectureDB.grade == grade, LectureDB.status == "published").all()
    lec_ids = [l.id for l in grade_lecs]
    total_lectures = len(lec_ids)

    completed_lectures = 0
    if lec_ids:
        completed_lectures = db.query(LectureProgressDB).filter(
            LectureProgressDB.student_phone == phone,
            LectureProgressDB.lecture_id.in_(lec_ids),
            LectureProgressDB.is_completed == True
        ).count()

    grade_quizzes = db.query(QuizDB).filter(QuizDB.grade == grade, QuizDB.is_published == True).all()
    quiz_ids = [q.id for q in grade_quizzes]
    total_quizzes = len(quiz_ids)
    completed_quizzes = 0
    if quiz_ids:
        completed_quizzes = db.query(GradeDB).filter(
            GradeDB.student_phone == phone,
            GradeDB.quiz_id.in_(quiz_ids)
        ).count()

    total_items = total_lectures + total_quizzes
    completed_items = completed_lectures + completed_quizzes
    completion_percent = int(round((completed_items / total_items) * 100)) if total_items > 0 else 0

    return {
        "completed_lectures": completed_lectures,
        "total_lectures": total_lectures,
        "completed_quizzes": completed_quizzes,
        "total_quizzes": total_quizzes,
        "completion_percent": completion_percent,
    }

def compute_bulk_students_progress(db: Session, students: list) -> Dict[str, int]:
    if not students:
        return {}
    phones = [s.phone for s in students]

    lecs_by_grade: Dict[str, set] = defaultdict(set)
    for lec_id, lec_grade in db.query(LectureDB.id, LectureDB.grade).filter(LectureDB.status == "published").all():
        lecs_by_grade[lec_grade or "12"].add(lec_id)

    quizzes_by_grade: Dict[str, set] = defaultdict(set)
    for qz_id, qz_grade in db.query(QuizDB.id, QuizDB.grade).filter(QuizDB.is_published == True).all():
        quizzes_by_grade[qz_grade or "12"].add(qz_id)

    completed_lecs_by_phone: Dict[str, set] = defaultdict(set)
    for st_phone, lec_id in (
        db.query(LectureProgressDB.student_phone, LectureProgressDB.lecture_id)
        .filter(LectureProgressDB.student_phone.in_(phones), LectureProgressDB.is_completed == True)
        .all()
    ):
        completed_lecs_by_phone[st_phone].add(lec_id)

    completed_quizzes_by_phone: Dict[str, set] = defaultdict(set)
    for st_phone, qz_id in (
        db.query(GradeDB.student_phone, GradeDB.quiz_id)
        .filter(GradeDB.student_phone.in_(phones), GradeDB.quiz_id != None)
        .all()
    ):
        completed_quizzes_by_phone[st_phone].add(qz_id)

    progress_map: Dict[str, int] = {}
    for s in students:
        st_g = s.grade or "12"
        grade_lec_ids = lecs_by_grade.get(st_g, set())
        grade_qz_ids = quizzes_by_grade.get(st_g, set())
        total_items = len(grade_lec_ids) + len(grade_qz_ids)
        if total_items == 0:
            progress_map[s.phone] = 0
            continue
        done_lecs = len(completed_lecs_by_phone.get(s.phone, set()) & grade_lec_ids)
        done_qzs = len(completed_quizzes_by_phone.get(s.phone, set()) & grade_qz_ids)
        progress_map[s.phone] = int(round(((done_lecs + done_qzs) / total_items) * 100))
    return progress_map

def compute_effective_blocks_for_student(db: Session, student_phone: str, lecture_id: int, raw_token: str = "") -> list:
    blocks = (
        db.query(LectureBlockDB)
        .filter(LectureBlockDB.lecture_id == lecture_id, LectureBlockDB.status == "published")
        .order_by(LectureBlockDB.order_index.asc(), LectureBlockDB.id.asc())
        .all()
    )
    prog_map = {
        bp.block_id: bp
        for bp in db.query(BlockProgressDB).filter_by(student_phone=student_phone, lecture_id=lecture_id).all()
    }
    passed_quiz_ids = {
        g.quiz_id for g in db.query(GradeDB).filter_by(student_phone=student_phone).all() if g.quiz_id
    }
    sub_map = {
        s.block_id: s
        for s in db.query(AssignmentSubmissionDB)
        .filter_by(student_phone=student_phone)
        .order_by(AssignmentSubmissionDB.id.asc())
        .all()
        if getattr(s, "block_id", None) is not None
    }
    now_ts = int(time.time())
    out = []
    prev_required_completed = True
    prev_quiz_id = None

    for b in blocks:
        bp = prog_map.get(b.id)
        st = bp.status if bp else "not_started"
        locked = False
        lock_reason = ""

        if b.available_from and b.available_from > 0 and now_ts < b.available_from:
            locked = True
            lock_reason = "لم يحن موعد إتاحة هذا العنصر بعد"
        elif b.available_until and b.available_until > 0 and now_ts > b.available_until:
            locked = True
            lock_reason = "انتهت فترة إتاحة هذا العنصر"
        elif b.unlock_rule == "after_prev" and not prev_required_completed:
            locked = True
            lock_reason = "يُفتح تلقائياً بعد إتمام العنصر السابق"
        elif b.unlock_rule == "after_quiz":
            target_qid = b.quiz_id or prev_quiz_id
            if target_qid and target_qid not in passed_quiz_ids:
                locked = True
                lock_reason = "يُفتح بعد إتمام الاختبار السابق"
            elif not prev_required_completed:
                locked = True
                lock_reason = "يُفتح بعد إتمام العنصر السابق"

        ref = "#" if locked else (b.content_ref or "")
        if not locked and ref.startswith("/secure_file/") and "token=" not in ref:
            st_obj = db.query(StudentDB).filter_by(phone=student_phone).first()
            st_tv = int(getattr(st_obj, "token_version", 0) or 0) if st_obj else 0
            ref = build_secure_file_url(ref, phone=student_phone, role="student", tv=st_tv)
        sub = sub_map.get(b.id) if b.block_type == "assignment" else None
        sub_data = None
        if sub is not None:
            raw_sub_at = getattr(sub, "submitted_at", None)
            sub_at_val = raw_sub_at.isoformat() if hasattr(raw_sub_at, "isoformat") else raw_sub_at
            sub_data = {
                "id": sub.id,
                "status": getattr(sub, "status", "submitted"),
                "score": getattr(sub, "score", None),
                "teacher_feedback": getattr(sub, "teacher_feedback", None) or getattr(sub, "feedback", None),
                "text_answer": getattr(sub, "text_answer", None) or getattr(sub, "answer_text", None),
                "file_url": getattr(sub, "file_url", None),
                "submitted_at": sub_at_val,
            }

        out.append({
            "id": b.id,
            "lecture_id": b.lecture_id,
            "order_index": b.order_index,
            "block_type": b.block_type,
            "title": b.title,
            "instructions": b.instructions or "",
            "content_ref": ref,
            "quiz_id": b.quiz_id,
            "is_required": bool(b.is_required),
            "duration_minutes": b.duration_minutes or 0,
            "unlock_rule": b.unlock_rule or "immediate",
            "status": "locked" if locked else st,
            "is_completed": (st == "completed"),
            "is_locked": locked,
            "lock_reason": lock_reason,
            "last_position_seconds": int(bp.last_position_seconds) if bp else 0,
            "assignment_submission": sub_data,
        })

        if b.block_type == "quiz" and b.quiz_id:
            prev_quiz_id = b.quiz_id
        if b.is_required:
            prev_required_completed = (st == "completed")

    return out

class StudentRegister(BaseModel):
    full_name: str
    phone: str
    custom_code: str
    parent_phone: Optional[str] = ""
    email: Optional[str] = None
    account_type: str
    grade: Optional[str] = "12"

class LoginRequest(BaseModel): phone: str; custom_code: str
class GenerateCodesReq(BaseModel): lecture_id: int; count: int
class GenerateBundleCodesReq(BaseModel): bundle_id: int; count: int
class RedeemReq(BaseModel): code: str
class ManualQuizCreate(BaseModel):
    title: str
    duration_minutes: int
    grade: Optional[str] = "12"
    subject_id: Optional[int] = None
    unit_name: Optional[str] = "عام"
    quiz_type: Optional[str] = "exam"
    pass_mark: Optional[int] = 50
    shuffle_questions: Optional[bool] = False
    due_date: Optional[int] = 0
class AIQuizCreate(BaseModel):
    topic: str
    num_questions: int
    duration_minutes: int
    grade: Optional[str] = "12"
    subject_id: Optional[int] = None
    unit_name: Optional[str] = "عام"
    difficulty: Optional[str] = "all"
    quiz_type: Optional[str] = "exam"
    pass_mark: Optional[int] = 50
    shuffle_questions: Optional[bool] = False
class QuestionUpdate(BaseModel):
    question_text: str
    option_1: str = ""
    option_2: str = ""
    option_3: str = ""
    option_4: str = ""
    correct_option: int = 1
    model_answer: Optional[str] = ""
    explanation: Optional[str] = ""
    marks: Optional[int] = 1
class AnswerCreate(BaseModel): answer_text: str
class QuizSubmitReq(BaseModel):
    quiz_id: int
    answers: Dict[str, int] = {}
    essay_answers: Optional[Dict[str, str]] = {}
class QuizAutosaveReq(BaseModel):
    answers: Optional[dict] = {}
    essay_answers: Optional[dict] = {}


@app.post("/autosave_quiz/{quiz_id}")
def autosave_quiz_attempt(quiz_id: int, data: QuizAutosaveReq, current_user: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    submitted_grade = db.query(GradeDB.id).filter_by(
        student_phone=current_user["phone"],
        quiz_id=quiz_id,
    ).first()
    if submitted_grade:
        raise HTTPException(status_code=400, detail="تم تسليم هذا التقييم مسبقاً")

    attempt = db.query(QuizAttemptDB).filter_by(student_phone=current_user["phone"], quiz_id=quiz_id).first()
    if not attempt:
        attempt = QuizAttemptDB(student_phone=current_user["phone"], quiz_id=quiz_id, started_at=int(time.time()))
        db.add(attempt)

    clean_answers: Dict[str, int] = {}
    for k, v in (data.answers or {}).items():
        if v is not None and str(v).strip() != "":
            try:
                clean_answers[str(k)] = int(v)
            except (ValueError, TypeError):
                pass

    clean_essays: Dict[str, str] = {}
    for k, v in (data.essay_answers or {}).items():
        if v is not None:
            clean_essays[str(k)] = str(v)

    attempt.draft_answers = json.dumps(
        {"answers": clean_answers, "essay_answers": clean_essays},
        ensure_ascii=False,
    )
    db.commit()
    return {"message": "saved"}
class InstantActivateReq(BaseModel):
    student_phone: str
    lecture_id: int
    duration_days: Optional[int] = 0
class RevokeAccessReq(BaseModel):
    student_phone: str
    lecture_id: int
class InstantBundleActivateReq(BaseModel):
    student_phone: str
    bundle_id: int
    duration_days: Optional[int] = 0
class StudentGradeUpdate(BaseModel): grade: str
class SubjectCreateReq(BaseModel): name: str; grade: str = "12"; description: Optional[str] = ""
class SubjectUpdateReq(BaseModel): name: Optional[str] = None; description: Optional[str] = None; is_active: Optional[bool] = None
class BundleCreateReq(BaseModel):
    title: str
    description: Optional[str] = ""
    price: int = 0
    grade: str = "12"
    subject_id: Optional[int] = None
    lecture_ids: List[int] = []
class BundleUpdateReq(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    price: Optional[int] = None
    is_active: Optional[bool] = None
    lecture_ids: Optional[List[int]] = None
class LectureUpdateReq(BaseModel):
    title: str
    price: int
    unit_name: Optional[str] = "الوحدة الأولى"
    grade: Optional[str] = "12"
    subject_id: Optional[int] = None
    video_url: Optional[str] = None
    status: Optional[str] = "published"
class BlockCreateReq(BaseModel):
    block_type: str = "video"
    title: str
    instructions: Optional[str] = ""
    content_ref: Optional[str] = ""
    quiz_id: Optional[int] = None
    is_required: Optional[bool] = True
    status: Optional[str] = "published"
    duration_minutes: Optional[int] = 0
    unlock_rule: Optional[str] = "immediate"
    available_from: Optional[int] = 0
    available_until: Optional[int] = 0
class BlockUpdateReq(BaseModel):
    block_type: Optional[str] = None
    title: Optional[str] = None
    instructions: Optional[str] = None
    content_ref: Optional[str] = None
    quiz_id: Optional[int] = None
    is_required: Optional[bool] = None
    status: Optional[str] = None
    duration_minutes: Optional[int] = None
    unlock_rule: Optional[str] = None
    available_from: Optional[int] = None
    available_until: Optional[int] = None
class BlockReorderReq(BaseModel):
    block_ids: List[int]
class BlockProgressReq(BaseModel):
    status: Optional[str] = None
    is_completed: Optional[bool] = None
    last_position_seconds: Optional[int] = None
class BankQuestionCreateReq(BaseModel):
    grade: str = "12"
    subject_id: Optional[int] = None
    unit_name: str = "عام"
    difficulty: str = "medium"
    question_type: Optional[str] = "mcq"
    question_text: str
    option_1: str = ""
    option_2: str = ""
    option_3: str = ""
    option_4: str = ""
    correct_option: int = 1
    model_answer: Optional[str] = ""
    explanation: Optional[str] = ""
    marks: Optional[int] = 1
class ImportedBankQuestion(BaseModel):
    question_text: str
    question_type: str
    options: Optional[List[str]] = None
    correct_answer: Optional[str] = ""
    correct_option: Optional[int] = None
    explanation: Optional[str] = ""
    topic: Optional[str] = ""
class BulkQuestionBankSaveReq(BaseModel):
    grade_id: str
    subject_id: Optional[int] = None
    questions: List[ImportedBankQuestion]
class ManualGradeSubmitReq(BaseModel):
    final_score: str
    teacher_note: Optional[str] = ""
class LectureProgressReq(BaseModel):
    last_position_seconds: Optional[int] = None
    is_completed: Optional[bool] = None
class AiTutorReq(BaseModel):
    question: str
    lecture_id: Optional[int] = None
class ChangePasswordReq(BaseModel):
    old_password: str
    new_password: str
class AdminResetPasswordReq(BaseModel):
    new_password: str
class AnnouncementCreateReq(BaseModel):
    title: str
    body: str
    grade: Optional[str] = "all"
    is_pinned: Optional[bool] = False
class AssignmentGradeReq(BaseModel):
    score: str
    teacher_feedback: Optional[str] = ""
    status: Optional[str] = "graded"

_HEALTH_CACHE: dict[str, object] = {"ts": 0.0, "backups_count": 0}

@app.get("/health")
def health_check(db: Session = Depends(get_db)):
    now = time.monotonic()
    if now - float(_HEALTH_CACHE["ts"]) >= 5.0:
        try:
            db.execute(text("SELECT 1")).scalar()
        except Exception:
            raise HTTPException(status_code=503, detail="Database unavailable")
        count = len([
            fn for fn in os.listdir(BACKUPS_DIR)
            if fn.endswith(".db") and os.path.isfile(os.path.join(BACKUPS_DIR, fn))
        ]) if os.path.isdir(BACKUPS_DIR) else 0
        _HEALTH_CACHE["ts"] = now
        _HEALTH_CACHE["backups_count"] = count
    return {
        "status": "healthy",
        "database": "connected",
        "backups_count": int(_HEALTH_CACHE["backups_count"]),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

@app.get("/admin/system_check")
def admin_system_check(admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    inspector = inspect(engine)
    tables = inspector.get_table_names()
    return {
        "status": "ok",
        "tables_count": len(tables),
        "tables": tables,
        "gemini_configured": bool(GEMINI_API_KEY),
        "telegram_configured": bool(TELEGRAM_BOT_TOKEN and ADMIN_CHAT_ID),
        "student_ui": "student_2.html" if os.path.exists(os.path.join(BASE_DIR, "student_2.html")) else "student.html",
        "admin_ui": "admin.html" if os.path.exists(os.path.join(BASE_DIR, "admin.html")) else "missing",
        "index_ui": "index_2.html" if os.path.exists(os.path.join(BASE_DIR, "index_2.html")) else "index.html",
    }

@app.get("/admin/backup/download")
def download_admin_backup(admin: dict = Depends(get_current_admin)):
    backup_path = create_sqlite_backup(prefix="manual")
    record_audit_log(None, "download_admin_backup", "/admin/backup/download")
    return FileResponse(
        path=backup_path,
        filename=os.path.basename(backup_path),
        media_type="application/octet-stream"
    )

@app.get("/admin/audit_logs/")
def get_audit_logs(limit: int = Query(50, ge=1, le=200), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    logs = db.query(AuditLogDB).order_by(AuditLogDB.id.desc()).limit(limit).all()
    return [
        {
            "id": l.id,
            "actor": l.actor,
            "action": l.action,
            "target": l.target,
            "details": l.details,
            "created_at": l.created_at,
        }
        for l in logs
    ]

def _sanitize_csv_cell(val):
    if val is None or isinstance(val, (int, float)):
        return val
    s = str(val)
    stripped = s.lstrip()
    if stripped and stripped[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{s}"
    return s

@app.get("/admin/export/students.csv")
def export_students_csv(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    q = db.query(StudentDB)
    if g:
        q = q.filter(StudentDB.grade == g)
    students = q.order_by(StudentDB.id.desc()).all()
    progress_map = compute_bulk_students_progress(db, students)

    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow(["ID", "الاسم الكامل", "رقم الهاتف", "هاتف ولي الأمر", "الصف الدراسي", "النوع", "الحالة", "نسبة الإنجاز %"])
    for s in students:
        writer.writerow([_sanitize_csv_cell(col) for col in [
            s.id,
            s.full_name,
            s.phone,
            s.parent_phone or "",
            GRADE_LABELS.get(s.grade or "12", s.grade),
            "سنتر" if s.account_type == "center" else "أونلاين",
            "مفعل" if s.is_approved else "معلق",
            progress_map.get(s.phone, 0),
        ]])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=students_report.csv"},
    )

@app.get("/admin/export/grades.csv")
def export_grades_csv(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    all_grades = db.query(GradeDB).order_by(GradeDB.id.desc()).all()
    quizzes = {qz.id: (qz.grade or "12") for qz in db.query(QuizDB).all()}
    students = {st.phone: (st.grade or "12") for st in db.query(StudentDB).all()}

    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow(["ID", "اسم الطالب", "رقم الهاتف", "الصف الدراسي", "الامتحان", "الدرجة", "حالة التصحيح", "متأخر"])
    for item in all_grades:
        item_grade = quizzes.get(item.quiz_id) or students.get(item.student_phone) or "12"
        if g and item_grade != g:
            continue
        writer.writerow([_sanitize_csv_cell(col) for col in [
            item.id,
            item.student_name,
            item.student_phone,
            GRADE_LABELS.get(item_grade, item_grade),
            item.quiz_title,
            item.score,
            "بانتظار التصحيح" if item.needs_grading else "معتمد",
            "نعم" if item.is_late else "لا",
        ]])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=grades_report.csv"},
    )
@app.get("/admin/analytics/")
def get_admin_analytics(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    st_q = db.query(StudentDB)
    lec_q = db.query(LectureDB)
    qz_q = db.query(QuizDB)
    if g:
        st_q = st_q.filter(StudentDB.grade == g)
        lec_q = lec_q.filter(LectureDB.grade == g)
        qz_q = qz_q.filter(QuizDB.grade == g)

    students = st_q.all()
    lectures = lec_q.all()
    quizzes = qz_q.all()
    quiz_ids = {q.id for q in quizzes}

    all_grades = [gr for gr in db.query(GradeDB).all() if not g or gr.quiz_id in quiz_ids]
    percentages = []
    question_stats: Dict[str, dict] = {}

    for gr in all_grades:
        m = re.search(r"\((\d+)%\)", gr.score or "")
        if m:
            percentages.append(int(m.group(1)))
        try:
            parsed = json.loads(gr.details or "{}")
            ans_list = parsed if isinstance(parsed, list) else parsed.get("answers", [])
            for a in ans_list:
                q_txt = (a.get("q") or "").strip()
                if not q_txt or a.get("type") == "essay":
                    continue
                if q_txt not in question_stats:
                    question_stats[q_txt] = {"question": q_txt, "attempts": 0, "correct": 0}
                question_stats[q_txt]["attempts"] += 1
                if a.get("sel") == a.get("cor"):
                    question_stats[q_txt]["correct"] += 1
        except Exception:
            pass

    avg_score = round(sum(percentages) / len(percentages), 1) if percentages else 0
    pass_rate = round((sum(1 for p in percentages if p >= 50) / len(percentages)) * 100, 1) if percentages else 0

    hardest_questions = []
    for qs in question_stats.values():
        acc = round((qs["correct"] / qs["attempts"]) * 100, 1) if qs["attempts"] > 0 else 0
        hardest_questions.append({
            "question": qs["question"],
            "attempts": qs["attempts"],
            "accuracy_percent": acc,
        })
    hardest_questions.sort(key=lambda x: (x["accuracy_percent"], -x["attempts"]))

    lec_ids = [l.id for l in lectures]
    completed_lec_records = (
        db.query(LectureProgressDB)
        .filter(LectureProgressDB.lecture_id.in_(lec_ids), LectureProgressDB.is_completed == True)
        .count()
        if lec_ids else 0
    )

    return {
        "grade": g or "all",
        "students_total": len(students),
        "students_active": sum(1 for s in students if s.is_approved),
        "lectures_total": len(lectures),
        "quizzes_total": len(quizzes),
        "submissions_total": len(all_grades),
        "average_score_percent": avg_score,
        "pass_rate_percent": pass_rate,
        "completed_lecture_events": completed_lec_records,
        "hardest_questions": hardest_questions[:5],
    }

@app.post("/register/")
def register_student(student: StudentRegister, db: Session = Depends(get_db)):
    if not re.fullmatch(r"^01[0125][0-9]{8}$", (student.phone or "").strip()):
        raise HTTPException(status_code=400, detail="رقم الهاتف غير صحيح!")
    parent_clean = (student.parent_phone or "").strip()
    if parent_clean and not re.fullmatch(r"^01[0125][0-9]{8}$", parent_clean):
        raise HTTPException(status_code=400, detail="رقم هاتف ولي الأمر غير صحيح!")
    if not student.full_name or len(student.full_name.strip()) < 3:
        raise HTTPException(status_code=400, detail="الاسم مطلوب!")
    if not student.custom_code or len(student.custom_code.strip()) < 6:
        raise HTTPException(status_code=400, detail="الرقم السري يجب ألا يقل عن 6 أحرف أو أرقام!")
    if student.account_type not in ("center", "online"):
        raise HTTPException(status_code=400, detail="نوع الحساب غير صالح!")
    grade_clean = normalize_grade(student.grade, allow_all=False)
    phone_clean = student.phone.strip()
    if db.query(StudentDB).filter(StudentDB.phone == phone_clean).first():
        raise HTTPException(status_code=400, detail="رقم الهاتف مسجل بالفعل.")

    hashed_code = get_password_hash(student.custom_code)
    db.add(StudentDB(
        full_name=student.full_name.strip(),
        phone=phone_clean,
        custom_code_hash=hashed_code,
        parent_phone=parent_clean,
        email=(student.email or "").strip() or None,
        account_type=student.account_type,
        grade=grade_clean,
        is_approved=False,
        avatar_path=""
    ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="رقم الهاتف مسجل بالفعل.")
    notify_admin_telegram(
        f"🆕 تسجيل طالب جديد:\nالاسم: {student.full_name.strip()}\nالهاتف: {phone_clean}\nالصف: {GRADE_LABELS.get(grade_clean, grade_clean)}\nالنوع: {student.account_type}"
    )
    return {"message": "تم التسجيل بنجاح، بانتظار تفعيل المستر للحساب."}

@app.post("/login/")
def login_student(data: LoginRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    phone_clean = (data.phone or "").strip()
    check_rate_limit(f"student_ip:{client_ip}", max_attempts=600, window_sec=60)
    check_rate_limit(f"student_phone:{phone_clean}", max_attempts=10, window_sec=60)
    check_rate_limit(f"student:{client_ip}:{phone_clean}")
    student = db.query(StudentDB).filter(StudentDB.phone == phone_clean).first()
    if not student or not verify_password(data.custom_code, student.custom_code_hash):
        raise HTTPException(status_code=401, detail="البيانات غير صحيحة")
    if not student.is_approved:
        raise HTTPException(status_code=403, detail="حسابك قيد المراجعة أو موقوف")
    LOGIN_ATTEMPTS.pop(f"student:{client_ip}:{phone_clean}", None)
    LOGIN_ATTEMPTS.pop(f"student_phone:{phone_clean}", None)
    st_grade = student.grade or "12"
    tv = int(getattr(student, "token_version", 0) or 0)
    token = create_access_token({"sub": student.phone, "role": "student", "grade": st_grade, "tv": tv})
    return {
        "access_token": token,
        "token_type": "bearer",
        "student_name": student.full_name,
        "phone": student.phone,
        "account_type": student.account_type,
        "grade": st_grade,
        "grade_label": GRADE_LABELS.get(st_grade, "الصف الثالث الثانوي"),
        "avatar_path": student.avatar_path or "",
    }

@app.post("/admin/login")
def login_admin(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"admin:{client_ip}")
    env_user = (os.getenv("ADMIN_USERNAME") or "").strip()
    env_pass = (os.getenv("ADMIN_PASSWORD") or "").strip()
    if not env_user or not env_pass:
        raise HTTPException(status_code=503, detail="بيانات الإدارة غير مهيأة في إعدادات السيرفر")
    valid_user = secrets.compare_digest(form_data.username.encode("utf-8"), env_user.encode("utf-8"))
    valid_pass = secrets.compare_digest(form_data.password.encode("utf-8"), env_pass.encode("utf-8"))
    if not (valid_user and valid_pass):
        raise HTTPException(status_code=401, detail="بيانات الإدارة غير صحيحة")
    LOGIN_ATTEMPTS.pop(f"admin:{client_ip}", None)
    return {
        "access_token": create_access_token({"sub": "admin", "role": "admin", "tv": get_admin_token_version()}),
        "token_type": "bearer",
    }


@app.post("/students/{student_id}/reset_password")
def admin_reset_student_password(student_id: int, data: AdminResetPasswordReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    st_obj = db.query(StudentDB).filter_by(id=student_id).first()
    if not st_obj:
        raise HTTPException(status_code=404, detail="الطالب غير موجود")
    if not data.new_password or len(data.new_password.strip()) < 6:
        raise HTTPException(status_code=400, detail="كلمة المرور الجديدة يجب ألا تقل عن 6 أحرف أو أرقام")
    st_obj.custom_code_hash = get_password_hash(data.new_password.strip())
    st_obj.token_version = int(getattr(st_obj, "token_version", 0) or 0) + 1
    log_audit(db, "reset_student_password", st_obj.phone, f"Reset password for {st_obj.full_name}")
    db.commit()
    return {"message": f"تم تعيين كلمة المرور الجديدة للطالب {st_obj.full_name} بنجاح"}


@app.post("/student/change_password")
def change_student_password(data: ChangePasswordReq, student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    st_obj = db.query(StudentDB).filter_by(phone=student["phone"]).first()
    if not st_obj:
        raise HTTPException(status_code=404, detail="الطالب غير موجود")
    if not verify_password(data.old_password, st_obj.custom_code_hash):
        raise HTTPException(status_code=400, detail="كلمة المرور الحالية غير صحيحة")
    new_pwd = (data.new_password or "").strip()
    if len(new_pwd) < 6:
        raise HTTPException(status_code=400, detail="كلمة المرور الجديدة يجب ألا تقل عن 6 أحرف")
    st_obj.custom_code_hash = get_password_hash(new_pwd)
    new_tv = int(getattr(st_obj, "token_version", 0) or 0) + 1
    st_obj.token_version = new_tv
    db.commit()
    st_grade = st_obj.grade or "12"
    new_token = create_access_token({"sub": st_obj.phone, "role": "student", "grade": st_grade, "tv": new_tv})
    return {
        "message": "تم تغيير كلمة المرور بنجاح",
        "access_token": new_token,
        "token_type": "bearer",
    }
@app.get("/student/profile")
def get_student_profile(request: Request, student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    raw_token = request.headers.get("Authorization", "").replace("Bearer ", "")
    st_obj = db.query(StudentDB).filter_by(phone=student["phone"]).first()
    st_grade = (st_obj.grade if st_obj else "12") or "12"
    avatar_raw = (st_obj.avatar_path if st_obj else "") or ""
    avatar_url = build_secure_file_url(avatar_raw, phone=student["phone"], role="student", tv=int(getattr(st_obj, "token_version", 0) or 0) if st_obj else 0)
    progress = compute_student_progress(db, student["phone"], st_grade)
    fav_count = db.query(FavoriteLectureDB).filter_by(student_phone=student["phone"]).count()
    unread_notifs = db.query(NotificationDB).filter_by(student_phone=student["phone"], is_read=False).count()

    last_prog = (
        db.query(LectureProgressDB)
        .filter_by(student_phone=student["phone"])
        .order_by(LectureProgressDB.updated_at.desc())
        .first()
    )
    continue_learning = None
    if last_prog:
        lec_obj = db.query(LectureDB).filter_by(id=last_prog.lecture_id, grade=st_grade, status="published").first()
        if lec_obj and has_valid_lecture_access(db, student["phone"], lec_obj):
            continue_learning = {
                "lecture_id": lec_obj.id,
                "title": lec_obj.title,
                "last_position_seconds": last_prog.last_position_seconds or 0,
                "is_completed": bool(last_prog.is_completed),
            }

    return {
        "full_name": st_obj.full_name if st_obj else student["full_name"],
        "phone": student["phone"],
        "email": st_obj.email if st_obj else "",
        "account_type": st_obj.account_type if st_obj else "center",
        "grade": st_grade,
        "grade_label": GRADE_LABELS.get(st_grade, "الصف الثالث الثانوي"),
        "avatar_url": avatar_url,
        "favorites_count": fav_count,
        "unread_notifications": unread_notifs,
        "progress": progress,
        "continue_learning": continue_learning,
    }

@app.get("/student/leaderboard")
def get_student_leaderboard(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    st_grade = student.get("grade") or "12"
    grade_students = db.query(StudentDB).filter_by(grade=st_grade, is_approved=True).all()
    if not grade_students:
        return {"my_rank": None, "top_students": []}

    progress_map = compute_bulk_students_progress(db, grade_students)
    grades_by_phone: Dict[str, List[int]] = defaultdict(list)
    for gr in db.query(GradeDB).all():
        m = re.search(r"\((\d+)%\)", gr.score or "")
        if m:
            grades_by_phone[gr.student_phone].append(int(m.group(1)))

    ranked = []
    for s in grade_students:
        scores = grades_by_phone.get(s.phone, [])
        avg_exam = round(sum(scores) / len(scores), 1) if scores else 0.0
        comp_pct = progress_map.get(s.phone, 0)
        points = int(round((avg_exam * 0.7) + (comp_pct * 0.3) + (len(scores) * 5)))
        ranked.append({
            "phone": s.phone,
            "full_name": s.full_name,
            "avg_exam_percent": avg_exam,
            "completion_percent": comp_pct,
            "exams_count": len(scores),
            "points": points,
            "is_me": s.phone == student["phone"],
        })

    ranked.sort(key=lambda x: (-x["points"], -x["avg_exam_percent"], -x["completion_percent"]))
    my_rank = next((idx + 1 for idx, r in enumerate(ranked) if r["phone"] == student["phone"]), None)

    top_out = []
    for idx, r in enumerate(ranked[:15]):
        top_out.append({
            "rank": idx + 1,
            "full_name": r["full_name"],
            "avg_exam_percent": r["avg_exam_percent"],
            "completion_percent": r["completion_percent"],
            "exams_count": r["exams_count"],
            "points": r["points"],
            "is_me": r["is_me"],
        })

    return {"my_rank": my_rank, "total_students": len(ranked), "top_students": top_out}

@app.get("/student/notifications")
def get_student_notifications(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    items = (
        db.query(NotificationDB)
        .filter_by(student_phone=student["phone"])
        .order_by(NotificationDB.id.desc())
        .limit(30)
        .all()
    )
    unread_count = db.query(NotificationDB).filter_by(student_phone=student["phone"], is_read=False).count()
    return {
        "unread_count": unread_count,
        "items": [
            {
                "id": n.id,
                "title": n.title,
                "body": n.body,
                "notif_type": n.notif_type or "info",
                "is_read": bool(n.is_read),
                "created_at": n.created_at or 0,
            }
            for n in items
        ],
    }

@app.post("/student/notifications/read-all")
def mark_all_notifications_read(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    db.query(NotificationDB).filter_by(student_phone=student["phone"], is_read=False).update({"is_read": True})
    db.commit()
    return {"message": "تم تعليم جميع الإشعارات كمقروءة"}

@app.post("/student/notifications/{notif_id}/read")
def mark_notification_read(notif_id: int, student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    n = db.query(NotificationDB).filter_by(id=notif_id, student_phone=student["phone"]).first()
    if not n:
        raise HTTPException(status_code=404, detail="الإشعار غير موجود")
    n.is_read = True
    db.commit()
    return {"message": "تم التحديث"}

# === الإعلانات والتنبيهات العامة (Announcements) ===
@app.get("/announcements/")
def get_announcements(grade: Optional[str] = Query(None), user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    if user["role"] == "admin":
        q = db.query(AnnouncementDB)
        if grade and grade != "all":
            g = normalize_grade(grade, allow_all=True)
            if g:
                q = q.filter(AnnouncementDB.grade.in_(["all", g]))
        items = q.order_by(AnnouncementDB.is_pinned.desc(), AnnouncementDB.id.desc()).limit(50).all()
    else:
        st_obj = db.query(StudentDB).filter_by(phone=user["phone"]).first()
        st_grade = (st_obj.grade if st_obj else "12") or "12"
        items = (
            db.query(AnnouncementDB)
            .filter(AnnouncementDB.grade.in_(["all", st_grade]))
            .order_by(AnnouncementDB.is_pinned.desc(), AnnouncementDB.id.desc())
            .limit(25)
            .all()
        )
    return [
        {
            "id": a.id,
            "title": a.title,
            "body": a.body,
            "grade": a.grade or "all",
            "is_pinned": bool(a.is_pinned),
            "created_at": a.created_at or 0,
        }
        for a in items
    ]

@app.post("/announcements/")
def create_announcement(data: AnnouncementCreateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    title_clean = (data.title or "").strip()
    body_clean = (data.body or "").strip()
    if not title_clean or not body_clean:
        raise HTTPException(status_code=400, detail="عنوان ونص الإعلان مطلوبان")
    g_raw = (data.grade or "all").strip().lower()
    g_clean = "all" if g_raw == "all" else normalize_grade(g_raw, allow_all=True) or "all"
    ann = AnnouncementDB(
        title=title_clean,
        body=body_clean,
        grade=g_clean,
        is_pinned=bool(data.is_pinned),
        created_at=int(time.time()),
    )
    db.add(ann)
    log_audit(db, "create_announcement", g_clean, title_clean)
    db.commit()
    db.refresh(ann)
    return {"message": "تم نشر الإعلان بنجاح", "announcement_id": ann.id}

@app.delete("/announcements/{ann_id}")
def delete_announcement(ann_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    ann = db.query(AnnouncementDB).filter_by(id=ann_id).first()
    if not ann:
        raise HTTPException(status_code=404, detail="الإعلان غير موجود")
    db.delete(ann)
    db.commit()
    return {"message": "تم حذف الإعلان"}

import struct
import zlib

MAX_TOTAL_STORAGE_BYTES = int(os.getenv("MAX_STORAGE_MB", "10240")) * 1024 * 1024  # افتراضياً 10 GB

def _get_directory_size_bytes(directory: str) -> int:
    total = 0
    if not os.path.isdir(directory):
        return 0
    for root, _, files in os.walk(directory):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total

def _check_storage_quota(incoming_bytes: int) -> None:
    used = _get_directory_size_bytes(UPLOADS_DIR)
    if used + incoming_bytes > MAX_TOTAL_STORAGE_BYTES:
        raise HTTPException(
            status_code=507,
            detail="تم الوصول للحد الأقصى لمساحة تخزين المنصة، يرجى التواصل مع الإدارة",
        )

def _validate_image_bytes(content: bytes, ext: str) -> None:
    ext = ext.lower()
    if ext in (".jpg", ".jpeg"):
        if len(content) < 12 or not content.startswith(b"\xff\xd8\xff"):
            raise HTTPException(status_code=400, detail="ملف صورة JPEG تالف أو غير صالح")
        if all(b == 0 for b in content[4:]):
            raise HTTPException(status_code=400, detail="بيانات صورة JPEG مزيفة")
    elif ext == ".png":
        if len(content) < 16 or not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(status_code=400, detail="ملف صورة PNG غير صالح")
        if all(b == 0 for b in content[8:]):
            raise HTTPException(status_code=400, detail="بيانات صورة PNG مزيفة")
    elif ext == ".webp":
        if len(content) < 16 or not content.startswith(b"RIFF") or content[8:12] != b"WEBP":
            raise HTTPException(status_code=400, detail="ملف صورة WEBP غير صالح")
        if all(b == 0 for b in content[12:]):
            raise HTTPException(status_code=400, detail="بيانات صورة WEBP مزيفة")
    elif ext == ".gif":
        if len(content) < 10 or not (content.startswith(b"GIF87a") or content.startswith(b"GIF89a")):
            raise HTTPException(status_code=400, detail="ملف صورة GIF غير صالح")
        
def _validate_upload_content(filename: str, content: bytes) -> None:
    ext = os.path.splitext(filename or "")[1].lower()
    if ext in (".jpg", ".jpeg", ".png", ".webp", ".gif"):
        _validate_image_bytes(content, ext)
    elif ext == ".pdf":
        if not content.lstrip().startswith(b"%PDF-"):
            raise HTTPException(status_code=400, detail="ملف PDF غير صالح")
    elif ext in (".docx", ".pptx", ".xlsx", ".zip"):
        if not content.startswith(b"PK\x03\x04"):
            raise HTTPException(status_code=400, detail="الملف المضغوط أو المستند غير صالح")

def _read_upload_bounded(upload_file: UploadFile, max_bytes: int, too_large_msg: str) -> bytes:
    chunks = []
    total = 0
    while True:
        chunk = upload_file.file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail=too_large_msg)
        chunks.append(chunk)
    if total == 0:
        raise HTTPException(status_code=400, detail="الملف فارغ")
    data = b"".join(chunks)
    _check_storage_quota(total)
    _validate_upload_content(upload_file.filename or "", data)
    return data

@app.post("/student/avatar")
def upload_student_avatar(
    request: Request,
    file: UploadFile = File(...),
    student: dict = Depends(get_current_student),
    db: Session = Depends(get_db)
):
    raw_token = request.headers.get("Authorization", "").replace("Bearer ", "")
    ext = os.path.splitext(file.filename or "")[1].lower()
    if file.content_type not in ["image/jpeg", "image/png", "image/webp"] or ext not in [".jpg", ".jpeg", ".png", ".webp"]:
        raise HTTPException(status_code=400, detail="يجب رفع صورة بصيغة JPG أو PNG أو WEBP فقط")

    content = _read_upload_bounded(
        file,
        5 * 1024 * 1024,
        "حجم صورة البروفايل يجب ألا يتجاوز 5 ميجابايت",
    )

    st_obj = db.query(StudentDB).filter_by(phone=student["phone"]).first()
    if not st_obj:
        raise HTTPException(status_code=404, detail="الطالب غير موجود")

    old_avatar = st_obj.avatar_path or ""
    if old_avatar.startswith("/secure_file/"):
        old_name = os.path.basename(old_avatar)
        old_path = os.path.join(UPLOADS_DIR, old_name)
        if os.path.exists(old_path):
            try:
                os.remove(old_path)
            except OSError:
                pass

    safe_filename = f"avatar_{generate_safe_filename(file.filename)}"
    path = os.path.join(UPLOADS_DIR, safe_filename)
    with open(path, "wb") as buffer:
        buffer.write(content)

    st_obj.avatar_path = f"/secure_file/{safe_filename}"
    db.commit()
    return {
        "message": "تم تحديث صورة البروفايل بنجاح",
        "avatar_url": build_secure_file_url(st_obj.avatar_path, raw_token=raw_token),
        "avatar_path": st_obj.avatar_path,
    }
@app.post("/lectures/{lecture_id}/progress")
def update_lecture_progress(
    lecture_id: int,
    data: LectureProgressReq,
    student: dict = Depends(get_current_student),
    db: Session = Depends(get_db)
):
    lec = db.query(LectureDB).filter_by(id=lecture_id).first()
    if not lec or (lec.status or "published") != "published":
        raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
    if (lec.grade or "12") != (student.get("grade") or "12"):
        raise HTTPException(status_code=403, detail="هذه المحاضرة مخصصة لصف دراسي آخر")
    if not has_valid_lecture_access(db, student["phone"], lec):
        raise HTTPException(status_code=403, detail="يجب تفعيل المحاضرة أو تجديد الاشتراك أولاً")

    prog = db.query(LectureProgressDB).filter_by(
        student_phone=student["phone"], lecture_id=lecture_id
    ).first()
    if not prog:
        prog = LectureProgressDB(
            student_phone=student["phone"],
            lecture_id=lecture_id,
            is_completed=False,
            last_position_seconds=0,
            updated_at=int(time.time())
        )
        db.add(prog)

    if data.last_position_seconds is not None:
        if data.last_position_seconds < 0:
            raise HTTPException(status_code=400, detail="موضع التشغيل غير صالح")
        prog.last_position_seconds = int(data.last_position_seconds)
    if data.is_completed is not None:
        prog.is_completed = bool(data.is_completed)
    prog.updated_at = int(time.time())
    db.commit()

    st_grade = student.get("grade") or "12"
    summary = compute_student_progress(db, student["phone"], st_grade)
    return {
        "message": "تم حفظ التقدم بنجاح",
        "lecture_id": lecture_id,
        "is_completed": prog.is_completed,
        "last_position_seconds": prog.last_position_seconds,
        "progress": summary,
    }

@app.post("/favorites/{lecture_id}")
def toggle_favorite_lecture(
    lecture_id: int,
    student: dict = Depends(get_current_student),
    db: Session = Depends(get_db)
):
    lec = db.query(LectureDB).filter_by(id=lecture_id).first()
    if not lec:
        raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
    if (lec.grade or "12") != (student.get("grade") or "12"):
        raise HTTPException(status_code=403, detail="هذه المحاضرة مخصصة لصف دراسي آخر")

    existing = db.query(FavoriteLectureDB).filter_by(
        student_phone=student["phone"], lecture_id=lecture_id
    ).first()
    if existing:
        db.delete(existing)
        db.commit()
        return {"is_favorite": False, "message": "تمت الإزالة من المفضلة"}

    db.add(FavoriteLectureDB(student_phone=student["phone"], lecture_id=lecture_id))
    db.commit()
    return {"is_favorite": True, "message": "تمت الإضافة إلى المفضلة"}

@app.get("/favorites/")
def get_favorite_lectures(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    favs = db.query(FavoriteLectureDB).filter_by(student_phone=student["phone"]).all()
    return [f.lecture_id for f in favs]

# === منشئ المحاضرات المرن متعدد الكتل (Flexible Lecture Builder) ===
@app.get("/lectures/{lecture_id}/blocks")
def get_lecture_blocks(lecture_id: int, request: Request, user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    lec = db.query(LectureDB).filter_by(id=lecture_id).first()
    if not lec:
        raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
    if user["role"] == "admin":
        blocks = (
            db.query(LectureBlockDB)
            .filter_by(lecture_id=lecture_id)
            .order_by(LectureBlockDB.order_index.asc(), LectureBlockDB.id.asc())
            .all()
        )
        return [
            {
                "id": b.id,
                "lecture_id": b.lecture_id,
                "order_index": b.order_index,
                "block_type": b.block_type,
                "title": b.title,
                "instructions": b.instructions or "",
                "content_ref": b.content_ref or "",
                "quiz_id": b.quiz_id,
                "is_required": bool(b.is_required),
                "status": b.status or "published",
                "duration_minutes": b.duration_minutes or 0,
                "unlock_rule": b.unlock_rule or "immediate",
                "available_from": b.available_from or 0,
                "available_until": b.available_until or 0,
            }
            for b in blocks
        ]

    st_obj = db.query(StudentDB).filter_by(phone=user["phone"]).first()
    if not st_obj or not st_obj.is_approved:
        raise HTTPException(status_code=403, detail="غير مصرح")
    if (lec.grade or "12") != (st_obj.grade or "12"):
        raise HTTPException(status_code=403, detail="غير مصرح بالوصول لمحتوى صف آخر")
    if not has_valid_lecture_access(db, st_obj.phone, lec):
        raise HTTPException(status_code=403, detail="يجب تفعيل المحاضرة أولاً")
    raw_token = request.headers.get("Authorization", "").replace("Bearer ", "")
    return compute_effective_blocks_for_student(db, st_obj.phone, lecture_id, raw_token=raw_token)

@app.post("/lectures/{lecture_id}/blocks")
def add_lecture_block(lecture_id: int, data: BlockCreateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    lec = db.query(LectureDB).filter_by(id=lecture_id).first()
    if not lec:
        raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
    b_type = data.block_type if data.block_type in VALID_BLOCK_TYPES else "video"
    u_rule = data.unlock_rule if data.unlock_rule in VALID_UNLOCK_RULES else "immediate"
    st = data.status if data.status in ("draft", "published", "hidden") else "published"
    if not (data.title or "").strip():
        raise HTTPException(status_code=400, detail="عنوان العنصر مطلوب")
    if data.available_from and data.available_until and data.available_until > 0 and data.available_until < data.available_from:
        raise HTTPException(status_code=400, detail="تاريخ الانتهاء يجب أن يكون بعد تاريخ البداية")

    max_idx = db.query(LectureBlockDB).filter_by(lecture_id=lecture_id).count()
    blk = LectureBlockDB(
        lecture_id=lecture_id,
        order_index=max_idx,
        block_type=b_type,
        title=data.title.strip(),
        instructions=(data.instructions or "").strip(),
        content_ref=(data.content_ref or "").strip(),
        quiz_id=data.quiz_id,
        is_required=bool(data.is_required),
        status=st,
        duration_minutes=max(0, int(data.duration_minutes or 0)),
        unlock_rule=u_rule,
        available_from=int(data.available_from or 0),
        available_until=int(data.available_until or 0),
    )
    db.add(blk)
    log_audit(db, "add_block", f"lecture:{lecture_id}", f"Added block: {blk.title} ({b_type})")
    db.commit()
    db.refresh(blk)
    return {"message": "تمت إضافة العنصر للمحاضرة بنجاح", "block_id": blk.id}

@app.post("/lectures/{lecture_id}/blocks/upload")
def upload_lecture_block_file(
    lecture_id: int,
    title: str = Form(...),
    block_type: str = Form("pdf"),
    instructions: str = Form(""),
    is_required: bool = Form(True),
    unlock_rule: str = Form("immediate"),
    file: UploadFile = File(...),
    admin: dict = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    lec = db.query(LectureDB).filter_by(id=lecture_id).first()
    if not lec:
        raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
    if not file or not file.filename:
        raise HTTPException(status_code=400, detail="الملف مطلوب")
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in ALLOWED_LECTURE_EXTS:
        raise HTTPException(status_code=400, detail="صيغة الملف غير مسموح بها")

    safe_filename = f"block_{generate_safe_filename(file.filename)}"
    path = os.path.join(UPLOADS_DIR, safe_filename)
    save_upload_limited(file, path, 50 * 1024 * 1024)

    b_type = block_type if block_type in VALID_BLOCK_TYPES else "pdf"
    u_rule = unlock_rule if unlock_rule in VALID_UNLOCK_RULES else "immediate"
    max_idx = db.query(LectureBlockDB).filter_by(lecture_id=lecture_id).count()
    blk = LectureBlockDB(
        lecture_id=lecture_id,
        order_index=max_idx,
        block_type=b_type,
        title=title.strip() or file.filename,
        instructions=(instructions or "").strip(),
        content_ref=f"/secure_file/{safe_filename}",
        is_required=bool(is_required),
        status="published",
        unlock_rule=u_rule,
    )
    db.add(blk)
    db.commit()
    db.refresh(blk)
    return {"message": "تم رفع الملف وإضافته للمحاضرة", "block_id": blk.id, "content_ref": blk.content_ref}

@app.put("/lecture_blocks/{block_id}")
def update_lecture_block(block_id: int, data: BlockUpdateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    blk = db.query(LectureBlockDB).filter_by(id=block_id).first()
    if not blk:
        raise HTTPException(status_code=404, detail="العنصر غير موجود")
    if data.title is not None and data.title.strip():
        blk.title = data.title.strip()
    if data.block_type is not None and data.block_type in VALID_BLOCK_TYPES:
        blk.block_type = data.block_type
    if data.instructions is not None:
        blk.instructions = data.instructions.strip()
    if data.content_ref is not None:
        blk.content_ref = data.content_ref.strip()
    if data.quiz_id is not None:
        blk.quiz_id = data.quiz_id
    if data.is_required is not None:
        blk.is_required = bool(data.is_required)
    if data.status is not None and data.status in ("draft", "published", "hidden"):
        blk.status = data.status
    if data.duration_minutes is not None:
        blk.duration_minutes = max(0, int(data.duration_minutes))
    if data.unlock_rule is not None and data.unlock_rule in VALID_UNLOCK_RULES:
        blk.unlock_rule = data.unlock_rule
    if data.available_from is not None:
        blk.available_from = int(data.available_from)
    if data.available_until is not None:
        blk.available_until = int(data.available_until)
    db.commit()
    return {"message": "تم تحديث العنصر بنجاح"}

@app.post("/lecture_blocks/{block_id}/duplicate")
def duplicate_lecture_block(block_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    blk = db.query(LectureBlockDB).filter_by(id=block_id).first()
    if not blk:
        raise HTTPException(status_code=404, detail="العنصر غير موجود")
    max_idx = db.query(LectureBlockDB).filter_by(lecture_id=blk.lecture_id).count()
    copy_blk = LectureBlockDB(
        lecture_id=blk.lecture_id,
        order_index=max_idx,
        block_type=blk.block_type,
        title=f"{blk.title} (نسخة)",
        instructions=blk.instructions,
        content_ref=blk.content_ref,
        quiz_id=blk.quiz_id,
        is_required=blk.is_required,
        status=blk.status,
        duration_minutes=blk.duration_minutes,
        unlock_rule=blk.unlock_rule,
        available_from=blk.available_from,
        available_until=blk.available_until,
    )
    db.add(copy_blk)
    db.commit()
    return {"message": "تم تكرار العنصر بنجاح", "block_id": copy_blk.id}

@app.delete("/lecture_blocks/{block_id}")
def delete_lecture_block(block_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    blk = db.query(LectureBlockDB).filter_by(id=block_id).first()
    if not blk:
        raise HTTPException(status_code=404, detail="العنصر غير موجود")
    db.query(BlockProgressDB).filter_by(block_id=block_id).delete()
    db.query(AssignmentSubmissionDB).filter_by(block_id=block_id).delete()
    db.delete(blk)
    db.commit()
    return {"message": "تم حذف العنصر"}

@app.post("/lectures/{lecture_id}/blocks/reorder")
def reorder_lecture_blocks(lecture_id: int, data: BlockReorderReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    blocks = {b.id: b for b in db.query(LectureBlockDB).filter_by(lecture_id=lecture_id).all()}
    for idx, bid in enumerate(data.block_ids):
        if bid in blocks:
            blocks[bid].order_index = idx
    db.commit()
    return {"message": "تم حفظ الترتيب الجديد"}

@app.post("/lecture_blocks/{block_id}/progress")
def update_block_progress(block_id: int, data: BlockProgressReq, student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    blk = db.query(LectureBlockDB).filter_by(id=block_id).first()
    if not blk:
        raise HTTPException(status_code=404, detail="العنصر غير موجود")
    lec = db.query(LectureDB).filter_by(id=blk.lecture_id).first()
    if not lec or not has_valid_lecture_access(db, student["phone"], lec):
        raise HTTPException(status_code=403, detail="غير مصرح")

    bp = db.query(BlockProgressDB).filter_by(student_phone=student["phone"], block_id=block_id).first()
    if not bp:
        bp = BlockProgressDB(
            student_phone=student["phone"],
            lecture_id=blk.lecture_id,
            block_id=block_id,
            status="in_progress",
            last_position_seconds=0,
            updated_at=int(time.time()),
        )
        db.add(bp)
    if data.is_completed is True:
        bp.status = "completed"
    elif data.is_completed is False:
        bp.status = "in_progress"
    elif data.status in ("not_started", "in_progress", "completed"):
        bp.status = data.status
    if data.last_position_seconds is not None and data.last_position_seconds >= 0:
        bp.last_position_seconds = int(data.last_position_seconds)
    bp.updated_at = int(time.time())
    db.flush()

    req_blocks = db.query(LectureBlockDB).filter_by(lecture_id=blk.lecture_id, status="published", is_required=True).all()
    if req_blocks:
        done_ids = {
            x.block_id for x in db.query(BlockProgressDB).filter_by(
                student_phone=student["phone"], lecture_id=blk.lecture_id, status="completed"
            ).all()
        }
        all_req_done = all(rb.id in done_ids for rb in req_blocks)
        lp = db.query(LectureProgressDB).filter_by(student_phone=student["phone"], lecture_id=blk.lecture_id).first()
        if not lp:
            lp = LectureProgressDB(student_phone=student["phone"], lecture_id=blk.lecture_id, updated_at=int(time.time()))
            db.add(lp)
        lp.is_completed = all_req_done
        lp.updated_at = int(time.time())

    db.commit()
    return {"message": "تم تحديث تقدم العنصر", "status": bp.status, "is_completed": (bp.status == "completed")}

# === نظام تسليم وتصحيح الواجبات (Assignments) ===
@app.post("/lecture_blocks/{block_id}/submit_assignment")
def submit_block_assignment(
    block_id: int,
    text_answer: str = Form(""),
    file: Optional[UploadFile] = File(None),
    student: dict = Depends(get_current_student),
    db: Session = Depends(get_db)
):
    blk = db.query(LectureBlockDB).filter_by(id=block_id).first()
    if not blk:
        raise HTTPException(status_code=404, detail="عنصر الواجب غير موجود")
    lec = db.query(LectureDB).filter_by(id=blk.lecture_id).first()
    if not lec or not has_valid_lecture_access(db, student["phone"], lec):
        raise HTTPException(status_code=403, detail="غير مصرح")

    txt_clean = (text_answer or "").strip()
    saved_file = ""
    if file and file.filename:
        ext = os.path.splitext(file.filename)[1].lower()
        if ext not in {".pdf", ".png", ".jpg", ".jpeg", ".webp", ".doc", ".docx", ".zip"}:
            raise HTTPException(status_code=400, detail="صيغة ملف الواجب غير مدعومة (PDF أو صور أو Word)")
        safe_fn = f"assign_{generate_safe_filename(file.filename)}"
        full_p = os.path.join(UPLOADS_DIR, safe_fn)
        save_upload_limited(file, full_p, 50 * 1024 * 1024)
        saved_file = f"/secure_file/{safe_fn}"

    if not txt_clean and not saved_file:
        raise HTTPException(status_code=400, detail="يرجى كتابة إجابة أو إرفاق ملف الواجب")

    now_ts = int(time.time())
    existing = db.query(AssignmentSubmissionDB).filter_by(student_phone=student["phone"], block_id=block_id).first()
    if existing:
        existing.text_answer = txt_clean
        if saved_file:
            existing.file_path = saved_file
        existing.status = "submitted"
        existing.submitted_at = now_ts
    else:
        db.add(AssignmentSubmissionDB(
            student_phone=student["phone"],
            student_name=student.get("full_name", ""),
            lecture_id=blk.lecture_id,
            block_id=block_id,
            text_answer=txt_clean,
            file_path=saved_file,
            status="submitted",
            submitted_at=now_ts,
        ))

    bp = db.query(BlockProgressDB).filter_by(student_phone=student["phone"], block_id=block_id).first()
    if not bp:
        bp = BlockProgressDB(student_phone=student["phone"], lecture_id=blk.lecture_id, block_id=block_id)
        db.add(bp)
    bp.status = "completed"
    bp.updated_at = now_ts
    db.commit()

    notify_admin_telegram(
        f"📂 تسليم واجب جديد:\nالطالب: {student.get('full_name', '')} ({student['phone']})\nالواجب: {blk.title}"
    )
    return {"message": "تم تسليم الواجب بنجاح، بانتظار تقييم المستر."}

@app.get("/student/assignments")
def get_my_assignment_submissions(request: Request, student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    raw_token = request.headers.get("Authorization", "").replace("Bearer ", "")
    subs = db.query(AssignmentSubmissionDB).filter_by(student_phone=student["phone"]).order_by(AssignmentSubmissionDB.id.desc()).all()
    blocks = {b.id: b.title for b in db.query(LectureBlockDB).all()}
    lecs = {l.id: l.title for l in db.query(LectureDB).all()}
    return [
        {
            "id": s.id,
            "lecture_id": s.lecture_id,
            "lecture_title": lecs.get(s.lecture_id, "محاضرة"),
            "block_id": s.block_id,
            "block_title": blocks.get(s.block_id, "واجب"),
            "text_answer": s.text_answer,
            "file_url": build_secure_file_url(s.file_path, raw_token=raw_token) if s.file_path else "",
            "status": s.status,
            "score": s.score or "",
            "teacher_feedback": s.teacher_feedback or "",
            "submitted_at": s.submitted_at,
        }
        for s in subs
    ]

@app.get("/admin/assignments/")
def get_admin_assignments(
    grade: Optional[str] = Query(None),
    only_pending: bool = Query(False),
    admin: dict = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    g = normalize_grade(grade, allow_all=True)
    q = db.query(AssignmentSubmissionDB)
    if only_pending:
        q = q.filter(AssignmentSubmissionDB.status != "graded")
    subs = q.order_by(AssignmentSubmissionDB.id.desc()).all()
    blocks = {b.id: b.title for b in db.query(LectureBlockDB).all()}
    lecs = {l.id: l for l in db.query(LectureDB).all()}
    result = []
    for s in subs:
        lec_obj = lecs.get(s.lecture_id)
        item_grade = (lec_obj.grade if lec_obj else "12") or "12"
        if g and item_grade != g:
            continue
        result.append({
            "id": s.id,
            "student_name": s.student_name,
            "student_phone": s.student_phone,
            "grade": item_grade,
            "lecture_title": lec_obj.title if lec_obj else "محاضرة",
            "block_title": blocks.get(s.block_id, "واجب"),
            "text_answer": s.text_answer,
            "submission_text": s.text_answer,
            "file_path": s.file_path,
            "status": s.status,
            "score": s.score or "",
            "teacher_feedback": s.teacher_feedback or "",
            "submitted_at": s.submitted_at,
        })
    return result

@app.post("/admin/assignments/{sub_id}/grade")
def grade_assignment_submission(sub_id: int, data: AssignmentGradeReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    sub = db.query(AssignmentSubmissionDB).filter_by(id=sub_id).first()
    if not sub:
        raise HTTPException(status_code=404, detail="تسليم الواجب غير موجود")
    sub.score = (data.score or "").strip()
    sub.teacher_feedback = (data.teacher_feedback or "").strip()
    sub.status = data.status if data.status in ("graded", "returned") else "graded"
    sub.graded_at = int(time.time())
    blk = db.query(LectureBlockDB).filter_by(id=sub.block_id).first()
    b_title = blk.title if blk else "الواجب"
    create_student_notification(
        db,
        sub.student_phone,
        "📋 تم تصحيح الواجب",
        f"تم تقييم واجبك ({b_title}) - الدرجة: {sub.score}",
        "grade",
    )
    log_audit(db, "grade_assignment", sub.student_phone, f"Assignment #{sub_id}: {sub.score}")
    db.commit()
    return {"message": "تم حفظ تقييم الواجب بنجاح"}

@app.get("/subjects/")
def get_subjects(grade: Optional[str] = Query(None), user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    if user["role"] == "admin":
        g = normalize_grade(grade, allow_all=True)
        q = db.query(SubjectDB)
        if g:
            q = q.filter(SubjectDB.grade == g)
        return q.order_by(SubjectDB.grade.asc(), SubjectDB.id.asc()).all()

    st_obj = db.query(StudentDB).filter_by(phone=user["phone"]).first()
    st_grade = (st_obj.grade if st_obj else "12") or "12"
    return db.query(SubjectDB).filter_by(grade=st_grade, is_active=True).order_by(SubjectDB.id.asc()).all()

@app.post("/subjects/")
def create_subject(data: SubjectCreateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    name_clean = (data.name or "").strip()
    if not name_clean:
        raise HTTPException(status_code=400, detail="اسم المادة مطلوب")
    grade_clean = normalize_grade(data.grade, allow_all=False)
    if db.query(SubjectDB).filter_by(name=name_clean, grade=grade_clean).first():
        raise HTTPException(status_code=400, detail="هذه المادة موجودة بالفعل في نفس الصف")
    sub = SubjectDB(name=name_clean, grade=grade_clean, description=(data.description or "").strip(), is_active=True)
    db.add(sub); db.commit(); db.refresh(sub)
    return {"message": "تمت إضافة المادة بنجاح", "subject": sub}

@app.put("/subjects/{subject_id}")
def update_subject(subject_id: int, data: SubjectUpdateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    sub = db.query(SubjectDB).filter_by(id=subject_id).first()
    if not sub:
        raise HTTPException(status_code=404, detail="المادة غير موجودة")
    if data.name is not None:
        name_clean = data.name.strip()
        if not name_clean:
            raise HTTPException(status_code=400, detail="اسم المادة لا يمكن أن يكون فارغاً")
        sub.name = name_clean
    if data.description is not None:
        sub.description = data.description.strip()
    if data.is_active is not None:
        sub.is_active = data.is_active
    db.commit()
    return {"message": "تم تحديث المادة بنجاح"}

@app.delete("/subjects/{subject_id}")
def delete_subject(subject_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    sub = db.query(SubjectDB).filter_by(id=subject_id).first()
    if not sub:
        raise HTTPException(status_code=404, detail="المادة غير موجودة")
    if db.query(SubjectDB).filter_by(grade=sub.grade).count() <= 1:
        raise HTTPException(status_code=400, detail="يجب وجود مادة واحدة على الأقل في كل صف")
    fallback = db.query(SubjectDB).filter(SubjectDB.grade == sub.grade, SubjectDB.id != sub.id).first()
    fallback_id = fallback.id if fallback else None
    db.query(LectureDB).filter_by(subject_id=subject_id).update({"subject_id": fallback_id})
    db.query(QuizDB).filter_by(subject_id=subject_id).update({"subject_id": fallback_id})
    db.delete(sub); db.commit()
    return {"message": "تم حذف المادة ونقل محتواها للمادة البديلة"}

@app.get("/bundles/")
def get_bundles(grade: Optional[str] = Query(None), user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    subs = {s.id: s.name for s in db.query(SubjectDB).all()}
    lecs = {l.id: l for l in db.query(LectureDB).all()}
    mappings_by_bundle: Dict[int, List[int]] = defaultdict(list)
    for m in db.query(BundleLectureDB).all():
        mappings_by_bundle[m.bundle_id].append(m.lecture_id)

    if user["role"] == "admin":
        g = normalize_grade(grade, allow_all=True)
        q = db.query(BundleDB)
        if g:
            q = q.filter(BundleDB.grade == g)
        bundles = q.order_by(BundleDB.id.desc()).all()
        accessed_ids = set()
    else:
        st_obj = db.query(StudentDB).filter_by(phone=user["phone"]).first()
        st_grade = (st_obj.grade if st_obj else "12") or "12"
        bundles = db.query(BundleDB).filter_by(grade=st_grade, is_active=True).order_by(BundleDB.id.desc()).all()
        now_ts = int(time.time())
        accessed_ids = {
            r.lecture_id for r in db.query(LectureAccessDB).filter_by(student_phone=user["phone"]).all()
            if not r.expires_at or r.expires_at == 0 or r.expires_at > now_ts
        }

    result = []
    for b in bundles:
        lec_ids = [lid for lid in mappings_by_bundle.get(b.id, []) if lid in lecs]
        lec_titles = [lecs[lid].title for lid in lec_ids]
        is_unlocked = (
            user["role"] == "admin"
            or b.price == 0
            or (len(lec_ids) > 0 and all((lid in accessed_ids or lecs[lid].price == 0) for lid in lec_ids))
        )
        result.append({
            "id": b.id,
            "title": b.title,
            "description": b.description or "",
            "price": b.price,
            "grade": b.grade or "12",
            "subject_id": b.subject_id,
            "subject_name": subs.get(b.subject_id, "الكيمياء"),
            "is_active": bool(b.is_active),
            "lecture_ids": lec_ids,
            "lecture_titles": lec_titles,
            "lectures_count": len(lec_ids),
            "is_unlocked": is_unlocked,
        })
    return result

@app.post("/bundles/")
def create_bundle(data: BundleCreateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    title_clean = (data.title or "").strip()
    if not title_clean:
        raise HTTPException(status_code=400, detail="اسم الباقة مطلوب")
    if data.price < 0:
        raise HTTPException(status_code=400, detail="السعر غير منطقي")
    grade_clean = normalize_grade(data.grade, allow_all=False)
    sub_obj = resolve_subject(db, grade_clean, data.subject_id)

    unique_lec_ids = list(dict.fromkeys(data.lecture_ids or []))
    if not unique_lec_ids:
        raise HTTPException(status_code=400, detail="اختر محاضرة واحدة على الأقل داخل الباقة")

    lecs = db.query(LectureDB).filter(LectureDB.id.in_(unique_lec_ids)).all()
    if len(lecs) != len(unique_lec_ids):
        raise HTTPException(status_code=404, detail="إحدى المحاضرات المختارة غير موجودة")
    if any((l.grade or "12") != grade_clean for l in lecs):
        raise HTTPException(status_code=400, detail="جميع محاضرات الباقة يجب أن تتبع نفس الصف الدراسي")

    bundle = BundleDB(
        title=title_clean,
        description=(data.description or "").strip(),
        price=data.price,
        grade=grade_clean,
        subject_id=sub_obj.id if sub_obj else None,
        is_active=True,
    )
    db.add(bundle)
    db.commit()
    db.refresh(bundle)

    for lid in unique_lec_ids:
        db.add(BundleLectureDB(bundle_id=bundle.id, lecture_id=lid))
    db.commit()
    return {"message": "تم إنشاء الباقة المجمعة بنجاح", "bundle_id": bundle.id}

@app.put("/bundles/{bundle_id}")
def update_bundle(bundle_id: int, data: BundleUpdateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    b = db.query(BundleDB).filter_by(id=bundle_id).first()
    if not b:
        raise HTTPException(status_code=404, detail="الباقة غير موجودة")
    if data.title is not None:
        t = data.title.strip()
        if not t:
            raise HTTPException(status_code=400, detail="اسم الباقة مطلوب")
        b.title = t
    if data.description is not None:
        b.description = data.description.strip()
    if data.price is not None:
        if data.price < 0:
            raise HTTPException(status_code=400, detail="السعر غير منطقي")
        b.price = data.price
    if data.is_active is not None:
        b.is_active = bool(data.is_active)
    if data.lecture_ids is not None:
        unique_lec_ids = list(dict.fromkeys(data.lecture_ids))
        lecs = db.query(LectureDB).filter(LectureDB.id.in_(unique_lec_ids)).all() if unique_lec_ids else []
        if len(lecs) != len(unique_lec_ids):
            raise HTTPException(status_code=404, detail="إحدى المحاضرات غير موجودة")
        if any((l.grade or "12") != (b.grade or "12") for l in lecs):
            raise HTTPException(status_code=400, detail="جميع محاضرات الباقة يجب أن تتبع نفس الصف الدراسي")
        db.query(BundleLectureDB).filter_by(bundle_id=bundle_id).delete()
        for lid in unique_lec_ids:
            db.add(BundleLectureDB(bundle_id=bundle_id, lecture_id=lid))
    db.commit()
    return {"message": "تم تحديث الباقة بنجاح"}

@app.delete("/bundles/{bundle_id}")
def delete_bundle(bundle_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    b = db.query(BundleDB).filter_by(id=bundle_id).first()
    if not b:
        raise HTTPException(status_code=404, detail="الباقة غير موجودة")
    db.query(BundleLectureDB).filter_by(bundle_id=bundle_id).delete()
    db.delete(b)
    db.commit()
    return {"message": "تم حذف الباقة"}

@app.post("/bundles/generate_codes/")
def generate_bundle_codes(data: GenerateBundleCodesReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    if data.count < 1 or data.count > 1000:
        raise HTTPException(status_code=400, detail="العدد يجب أن يكون بين 1 و 1000")
    if not db.query(BundleDB).filter_by(id=data.bundle_id).first():
        raise HTTPException(status_code=404, detail="الباقة غير موجودة")
    codes = []
    for _ in range(data.count):
        c = f"PKG-{generate_random_code(8)}"
        db.add(BundleCodeDB(code=c, bundle_id=data.bundle_id))
        codes.append(c)
    db.commit()
    return {"message": "تم توليد أكواد الباقة بنجاح", "codes": codes}

@app.get("/bundles/codes/")
def get_all_bundle_codes(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    codes = db.query(BundleCodeDB).order_by(BundleCodeDB.id.desc()).all()
    if not g:
        return codes
    b_grades = {b.id: (b.grade or "12") for b in db.query(BundleDB).all()}
    return [c for c in codes if b_grades.get(c.bundle_id, "12") == g]

@app.post("/bundles/instant_activate/")
def instant_activate_bundle(data: InstantBundleActivateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    bundle = db.query(BundleDB).filter_by(id=data.bundle_id).first()
    if not bundle:
        raise HTTPException(status_code=404, detail="الباقة غير موجودة")
    student = db.query(StudentDB).filter_by(phone=data.student_phone).first()
    if not student:
        raise HTTPException(status_code=404, detail="رقم الطالب غير موجود في النظام")
    if (student.grade or "12") != (bundle.grade or "12"):
        raise HTTPException(status_code=400, detail="هذه الباقة مخصصة لصف دراسي مختلف عن صف الطالب")
    grant_bundle_access(db, student.phone, bundle.id, duration_days=data.duration_days or 0, granted_by="admin_bundle")
    create_student_notification(
        db,
        student.phone,
        "📦 تم تفعيل باقة دراسية",
        f"تم تفعيل باقة ({bundle.title}) وفتح جميع محاضراتها في حسابك.",
        "bundle",
    )
    log_audit(db, "instant_activate_bundle", student.phone, f"Bundle: {bundle.title} (days={data.duration_days or 0})")
    db.commit()
    return {"message": f"تم التفعيل اللحظي للباقة ({bundle.title}) للطالب {student.full_name}"}

@app.get("/question_bank/")
def get_question_bank(
    grade: Optional[str] = Query(None),
    difficulty: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    admin: dict = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    g = normalize_grade(grade, allow_all=True)
    subs = {s.id: s.name for s in db.query(SubjectDB).all()}
    q = db.query(QuestionBankDB)
    if g:
        q = q.filter(QuestionBankDB.grade == g)
    if difficulty and difficulty in ("easy", "medium", "hard"):
        q = q.filter(QuestionBankDB.difficulty == difficulty)
    if search and search.strip():
        term = search.strip()
        q = q.filter((QuestionBankDB.question_text.contains(term)) | (QuestionBankDB.unit_name.contains(term)))
    return [
        {
            "id": item.id,
            "grade": item.grade or "12",
            "subject_id": item.subject_id,
            "subject_name": subs.get(item.subject_id, "الكيمياء"),
            "unit_name": item.unit_name or "عام",
            "difficulty": item.difficulty or "medium",
            "question_type": item.question_type or "mcq",
            "question_text": item.question_text,
            "option_1": item.option_1,
            "option_2": item.option_2,
            "option_3": item.option_3,
            "option_4": item.option_4,
            "correct_option": item.correct_option,
            "model_answer": item.model_answer or "",
            "explanation": item.explanation or "",
            "marks": item.marks or 1,
        }
        for item in q.order_by(QuestionBankDB.id.desc()).all()
    ]

PDF_IMPORT_MAX_BYTES = 30 * 1024 * 1024
PDF_IMPORT_MAX_PAGES = 10

def _upload_pdf_to_gemini(pdf_path: str) -> tuple:
    headers = {
        "X-Goog-Upload-Protocol": "resumable",
        "X-Goog-Upload-Command": "start",
        "X-Goog-Upload-Header-Content-Length": str(os.path.getsize(pdf_path)),
        "X-Goog-Upload-Header-Content-Type": "application/pdf",
        "Content-Type": "application/json",
    }
    try:
        start = requests.post(
            "https://generativelanguage.googleapis.com/upload/v1beta/files",
            params={"key": GEMINI_API_KEY},
            headers=headers,
            json={"file": {"display_name": "questions-bank-import.pdf"}},
            timeout=30,
        )
        if not start.ok:
            raise HTTPException(status_code=502, detail="تعذر رفع ملف PDF إلى Gemini")
        upload_url = start.headers.get("x-goog-upload-url")
        if not upload_url:
            raise HTTPException(status_code=502, detail="لم يُرجع Gemini رابط رفع الملف")

        with open(pdf_path, "rb") as pdf_file:
            uploaded = requests.put(
                upload_url,
                headers={
                    "X-Goog-Upload-Offset": "0",
                    "X-Goog-Upload-Command": "upload, finalize",
                    "Content-Length": str(os.path.getsize(pdf_path)),
                },
                data=pdf_file,
                timeout=90,
            )
        if not uploaded.ok:
            raise HTTPException(status_code=502, detail="فشل رفع ملف PDF إلى Gemini")
        file_data = uploaded.json().get("file", {})
        file_name = file_data.get("name")
        file_uri = file_data.get("uri")
        if not file_name or not file_uri:
            raise HTTPException(status_code=502, detail="استجابة رفع الملف من Gemini غير مكتملة")

        deadline = time.monotonic() + 60
        while file_data.get("state") == "PROCESSING" and time.monotonic() < deadline:
            time.sleep(2)
            status_response = requests.get(
                f"https://generativelanguage.googleapis.com/v1beta/{file_name}",
                params={"key": GEMINI_API_KEY},
                timeout=20,
            )
            if not status_response.ok:
                raise HTTPException(status_code=502, detail="تعذر التحقق من تجهيز الملف في Gemini")
            file_data = status_response.json().get("file", status_response.json())
        if file_data.get("state") == "PROCESSING":
            raise HTTPException(status_code=504, detail="استغرق تجهيز ملف PDF وقتاً أطول من المتوقع")
        if file_data.get("state") == "FAILED":
            raise HTTPException(status_code=502, detail="تعذر على Gemini معالجة ملف PDF")
        return file_name, file_uri
    except requests.RequestException as exc:
        raise HTTPException(status_code=502, detail="تعذر الاتصال بخدمة Gemini لرفع الملف") from exc

def _delete_gemini_file(file_name: str) -> None:
    try:
        response = requests.delete(
            f"https://generativelanguage.googleapis.com/v1beta/{file_name}",
            params={"key": GEMINI_API_KEY},
            timeout=15,
        )
        if not response.ok:
            logger.warning("Gemini file cleanup failed for %s (HTTP %s)", file_name, response.status_code)
    except requests.RequestException as exc:
        logger.warning("Gemini file cleanup failed for %s: %s", file_name, exc)

def _extract_questions_with_gemini(file_uri: str, mode: str, question_type: str, max_questions: int, topic: str, total_pages: int) -> List[dict]:
    mode_instructions = {
        "extract_problems": "حوّل المسائل المحلولة والأفكار الموجودة في الصفحات إلى أسئلة، واستخرج خطوات الحل كاملة في الشرح.",
        "extract_bank": "استخرج الأسئلة الجاهزة من بنك الأسئلة كما هي، مع المحافظة على صياغتها وإجاباتها.",
        "generate_from_lesson": "أنشئ أسئلة جديدة أصيلة اعتماداً على شرح الدرس الموجود في الصفحات، ولا تنسب أسئلة جديدة للمصدر.",
    }
    type_instructions = {
        "mcq": "اجعل جميع الأسئلة اختياراً من متعدد. لكل سؤال أربعة اختيارات منطقية، وإجابة صحيحة واحدة، وثلاثة مشتتات مبنية على أخطاء شائعة.",
        "essay": "اجعل جميع الأسئلة مقالية، وضع الإجابة النموذجية وخطوات الحل الكاملة في correct_answer و explanation.",
        "mixed": "نوّع بين أسئلة الاختيار من متعدد والأسئلة المقالية. أسئلة الاختيار من متعدد لها أربعة اختيارات بالضبط.",
    }
    prompt = (
        "اقرأ صفحات PDF المرفقة بصرياً بدقة، بما فيها الصفحات الممسوحة ضوئياً والمعادلات الكيميائية والرياضية. "
        "انسخ الصيغ والمعادلات والكسور بصيغة LaTeX صحيحة: استخدم $...$ للمعادلات السطرية و $$...$$ للمعادلات المستقلة، "
        "واكتب الرموز الكيميائية بصيغة مثل $H_2SO_4$. لا تخترع قيماً غير ظاهرة في المصدر. "
        f"{mode_instructions[mode]} {type_instructions[question_type]} "
        f"الموضوع/الباب: {topic or 'استنتجه من الصفحات'}. "
        f"أعد JSON فقط وفق المخطط المطلوب، وبحد أقصى {max_questions} سؤالاً. "
        "في كل سؤال أعد question_text، و question_type بقيمة mcq أو essay، و options (أربعة نصوص في MCQ ومصفوفة فارغة للمقالي)، "
        "و correct_answer (نص الاختيار الصحيح حرفياً في MCQ أو الإجابة النموذجية في المقالي)، و explanation، و topic. "
        f"اجعل total_pages يساوي عدد صفحات الملف الأصلي وهو {total_pages}."
    )
    schema = {
        "type": "OBJECT",
        "properties": {
            "total_pages": {"type": "INTEGER"},
            "questions": {
                "type": "ARRAY",
                "items": {
                    "type": "OBJECT",
                    "properties": {
                        "question_text": {"type": "STRING"},
                        "question_type": {"type": "STRING", "enum": ["mcq", "essay"]},
                        "options": {"type": "ARRAY", "items": {"type": "STRING"}},
                        "correct_answer": {"type": "STRING"},
                        "explanation": {"type": "STRING"},
                        "topic": {"type": "STRING"},
                    },
                    "required": ["question_text", "question_type", "options", "correct_answer", "explanation", "topic"],
                },
            },
        },
        "required": ["total_pages", "questions"],
    }
    try:
        response = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent",
            params={"key": GEMINI_API_KEY},
            json={
                "contents": [{
                    "role": "user",
                    "parts": [
                        {"text": prompt},
                        {"file_data": {"mime_type": "application/pdf", "file_uri": file_uri}},
                    ],
                }],
                "generationConfig": {"responseMimeType": "application/json", "responseSchema": schema},
            },
            timeout=120,
        )
        if not response.ok:
            raise HTTPException(status_code=502, detail="فشل Gemini في استخراج الأسئلة من الملف")
        response_data = response.json()
        answer_text = response_data["candidates"][0]["content"]["parts"][0]["text"]
        answer_text = re.sub(r"^\s*```(?:json)?\s*|\s*```\s*$", "", answer_text, flags=re.IGNORECASE)
        extracted = json.loads(answer_text)
    except HTTPException:
        raise
    except (requests.RequestException, KeyError, IndexError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="تعذر قراءة استجابة Gemini؛ حاول تقليل نطاق الصفحات") from exc

    questions = extracted.get("questions")
    if not isinstance(questions, list):
        raise HTTPException(status_code=502, detail="صيغة الأسئلة المستخرجة من Gemini غير صالحة")
    clean_questions = []
    for item in questions[:max_questions]:
        if not isinstance(item, dict):
            raise HTTPException(status_code=502, detail="أحد الأسئلة المستخرجة غير صالح")
        q_type = item.get("question_type")
        q_text = item.get("question_text")
        options = item.get("options")
        correct_answer = str(item.get("correct_answer") or "").strip()
        if q_type not in ("mcq", "essay") or not isinstance(q_text, str) or not q_text.strip():
            raise HTTPException(status_code=502, detail="أحد الأسئلة المستخرجة يفتقد بيانات أساسية")
        if q_type == "mcq":
            if not isinstance(options, list) or len(options) != 4 or any(not isinstance(option, str) or not option.strip() for option in options):
                raise HTTPException(status_code=502, detail="أحد أسئلة الاختيار من متعدد لا يحتوي أربعة اختيارات صالحة")
            answer_index = next((i for i, option in enumerate(options) if option.strip().casefold() == correct_answer.casefold()), None)
            if answer_index is None and correct_answer in ("1", "2", "3", "4"):
                answer_index = int(correct_answer) - 1
            if answer_index is None:
                answer_letter = re.match(r"^\s*(?:الخيار\s*)?([A-D])\b", correct_answer, re.IGNORECASE)
                if answer_letter:
                    answer_index = ord(answer_letter.group(1).upper()) - ord("A")
            if answer_index is None:
                raise HTTPException(status_code=502, detail="تعذر مطابقة الإجابة الصحيحة بأحد الاختيارات")
            correct_answer = options[answer_index].strip()
            options = [option.strip() for option in options]
        else:
            options = []
        clean_questions.append({
            "question_text": q_text.strip(),
            "question_type": q_type,
            "options": options,
            "correct_answer": correct_answer,
            "explanation": str(item.get("explanation") or "").strip(),
            "topic": str(item.get("topic") or topic or "عام").strip(),
        })
    return clean_questions

@app.post("/admin/questions-bank/import-pdf")
def import_questions_from_pdf(
    file: UploadFile = File(...),
    grade_id: str = Form(...),
    subject_id: Optional[int] = Form(None),
    page_from: Optional[int] = Form(None),
    page_to: Optional[int] = Form(None),
    mode: str = Form(...),
    question_type: str = Form(...),
    max_questions: int = Form(15),
    topic: str = Form(""),
    admin: dict = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    temp_paths = []
    gemini_file_name = None
    try:
        if not GEMINI_API_KEY:
            raise HTTPException(status_code=503, detail="خدمة Gemini غير مهيأة؛ تحقق من GEMINI_API_KEY")
        if not file.filename or os.path.splitext(file.filename)[1].lower() != ".pdf":
            raise HTTPException(status_code=400, detail="يجب اختيار ملف بامتداد PDF")
        if mode not in ("extract_problems", "extract_bank", "generate_from_lesson"):
            raise HTTPException(status_code=400, detail="طريقة استخراج الأسئلة غير صالحة")
        if question_type not in ("mcq", "essay", "mixed"):
            raise HTTPException(status_code=400, detail="نوع الأسئلة غير صالح")
        if not 1 <= max_questions <= 30:
            raise HTTPException(status_code=400, detail="يجب أن يكون الحد الأقصى بين 1 و30 سؤالاً")
        grade_clean = normalize_grade(grade_id, allow_all=False)
        subject = resolve_subject(db, grade_clean, subject_id)

        with tempfile.NamedTemporaryFile(prefix="question_import_", suffix=".pdf", delete=False) as source_file:
            source_path = source_file.name
        temp_paths.append(source_path)
        save_upload_limited(file, source_path, PDF_IMPORT_MAX_BYTES)
        with open(source_path, "rb") as source_file:
            if source_file.read(5) != b"%PDF-":
                raise HTTPException(status_code=400, detail="محتوى الملف ليس ملف PDF صالحاً")
        try:
            reader = PdfReader(source_path, strict=False)
            if reader.is_encrypted:
                raise HTTPException(status_code=400, detail="لا يمكن استيراد ملف PDF مشفر")
            total_pages = len(reader.pages)
        except (PdfReadError, OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="تعذر قراءة ملف PDF؛ تحقق من سلامة الملف") from exc
        if total_pages < 1:
            raise HTTPException(status_code=400, detail="ملف PDF لا يحتوي صفحات")

        default_page_range = page_from is None and page_to is None
        selected_from = 1 if page_from is None else page_from
        selected_to = min(PDF_IMPORT_MAX_PAGES, total_pages) if default_page_range else (
            min(selected_from + PDF_IMPORT_MAX_PAGES - 1, total_pages) if page_to is None else page_to
        )
        if selected_from < 1 or selected_to < selected_from or selected_to > total_pages:
            raise HTTPException(status_code=400, detail=f"نطاق الصفحات غير صالح؛ عدد صفحات الملف {total_pages}")
        if selected_to - selected_from + 1 > PDF_IMPORT_MAX_PAGES:
            raise HTTPException(status_code=400, detail="الحد الأقصى 10 صفحات في كل دفعة")

        writer = PdfWriter()
        for page_index in range(selected_from - 1, selected_to):
            writer.add_page(reader.pages[page_index])
        with tempfile.NamedTemporaryFile(prefix="question_import_pages_", suffix=".pdf", delete=False) as cropped_file:
            cropped_path = cropped_file.name
        temp_paths.append(cropped_path)
        with open(cropped_path, "wb") as cropped_file:
            writer.write(cropped_file)

        gemini_file_name, file_uri = _upload_pdf_to_gemini(cropped_path)
        questions = _extract_questions_with_gemini(
            file_uri, mode, question_type, max_questions, topic.strip(), total_pages
        )
        return {
            "total_pages": total_pages,
            "page_from": selected_from,
            "page_to": selected_to,
            "default_page_range_applied": default_page_range,
            "warning": "تم اختيار أول 10 صفحات كحد أقصى؛ أعد الاستيراد بنطاقات متتابعة لبقية الملف." if default_page_range else "",
            "grade_id": grade_clean,
            "subject_id": subject.id if subject else None,
            "questions": questions,
        }
    finally:
        if gemini_file_name:
            _delete_gemini_file(gemini_file_name)
        for temp_path in temp_paths:
            try:
                os.remove(temp_path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                logger.warning("Temporary PDF cleanup failed: %s", exc)
        file.file.close()

@app.post("/admin/questions-bank/bulk-save")
def bulk_save_questions_to_bank(
    data: BulkQuestionBankSaveReq,
    admin: dict = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    if not data.questions or len(data.questions) > 30:
        raise HTTPException(status_code=400, detail="يجب اعتماد من سؤال إلى 30 سؤالاً في الدفعة")
    grade_clean = normalize_grade(data.grade_id, allow_all=False)
    subject = resolve_subject(db, grade_clean, data.subject_id)
    items = []
    for question in data.questions:
        q_type = question.question_type
        q_text = question.question_text.strip()
        answer = (question.correct_answer or "").strip()
        if q_type not in ("mcq", "essay") or not q_text:
            raise HTTPException(status_code=400, detail="نوع السؤال أو نصه غير صالح")
        options = question.options or []
        if q_type == "mcq":
            if len(options) != 4 or any(not option.strip() for option in options):
                raise HTTPException(status_code=400, detail="يجب أن يحتوي كل سؤال اختيار من متعدد على أربعة اختيارات")
            if question.correct_option is not None:
                if question.correct_option not in (1, 2, 3, 4):
                    raise HTTPException(status_code=400, detail="رقم الإجابة الصحيحة غير صالح")
                correct_option = question.correct_option
                if answer and options[correct_option - 1].strip() != answer:
                    raise HTTPException(status_code=400, detail="الإجابة الصحيحة لا تطابق الاختيار المحدد")
            else:
                matches = [index for index, option in enumerate(options, start=1) if option.strip().casefold() == answer.casefold()]
                if len(matches) != 1:
                    raise HTTPException(status_code=400, detail="حدد إجابة صحيحة واحدة مطابقة للاختيارات")
                correct_option = matches[0]
            option_values = [option.strip() for option in options]
        else:
            correct_option = 1
            option_values = ["", "", "", ""]
        items.append(QuestionBankDB(
            grade=grade_clean,
            subject_id=subject.id if subject else None,
            unit_name=(question.topic or "").strip() or "عام",
            difficulty="medium",
            question_type=q_type,
            question_text=q_text,
            option_1=option_values[0],
            option_2=option_values[1],
            option_3=option_values[2],
            option_4=option_values[3],
            correct_option=correct_option,
            model_answer=answer if q_type == "essay" else "",
            explanation=(question.explanation or "").strip(),
            marks=1,
        ))
    db.add_all(items)
    db.commit()
    return {"message": "تم حفظ الأسئلة المعتمدة في بنك الأسئلة", "count": len(items)}

@app.post("/question_bank/")
def add_bank_question(data: BankQuestionCreateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    q_type = data.question_type if data.question_type in VALID_QUESTION_TYPES else "mcq"
    if q_type in ("mcq", "true_false") and data.correct_option not in (1, 2, 3, 4):
        raise HTTPException(status_code=400, detail="الإجابة الصحيحة يجب أن تكون من 1 إلى 4")
    if data.difficulty not in ("easy", "medium", "hard"):
        raise HTTPException(status_code=400, detail="مستوى الصعوبة غير صالح")
    if not data.question_text.strip():
        raise HTTPException(status_code=400, detail="نص السؤال مطلوب")
    grade_clean = normalize_grade(data.grade, allow_all=False)
    sub_obj = resolve_subject(db, grade_clean, data.subject_id)
    opt1 = "صح" if q_type == "true_false" else data.option_1.strip()
    opt2 = "خطأ" if q_type == "true_false" else data.option_2.strip()
    item = QuestionBankDB(
        grade=grade_clean,
        subject_id=sub_obj.id if sub_obj else None,
        unit_name=(data.unit_name or "").strip() or "عام",
        difficulty=data.difficulty,
        question_type=q_type,
        question_text=data.question_text.strip(),
        option_1=opt1,
        option_2=opt2,
        option_3="" if q_type == "true_false" else data.option_3.strip(),
        option_4="" if q_type == "true_false" else data.option_4.strip(),
        correct_option=data.correct_option if q_type in ("mcq", "true_false") else 1,
        model_answer=(data.model_answer or "").strip(),
        explanation=(data.explanation or "").strip(),
        marks=max(1, int(data.marks or 1)),
    )
    db.add(item); db.commit()
    return {"message": "تمت إضافة السؤال إلى بنك الأسئلة الدائم"}

@app.delete("/question_bank/{item_id}")
def delete_bank_question(item_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    item = db.query(QuestionBankDB).filter_by(id=item_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="السؤال غير موجود")
    db.delete(item); db.commit()
    return {"message": "تم حذف السؤال من البنك"}

@app.get("/admin/stats/")
def get_admin_stats(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    st_q = db.query(StudentDB)
    lec_q = db.query(LectureDB)
    quiz_q = db.query(QuizDB)
    ques_q = db.query(QuestionDB).filter_by(needs_teacher=True)
    sub_q = db.query(SubjectDB).filter_by(is_active=True)
    if g:
        st_q = st_q.filter(StudentDB.grade == g)
        lec_q = lec_q.filter(LectureDB.grade == g)
        quiz_q = quiz_q.filter(QuizDB.grade == g)
        ques_q = ques_q.filter(QuestionDB.grade == g)
        sub_q = sub_q.filter(SubjectDB.grade == g)

    pending_recs = db.query(ReceiptDB).filter_by(status="pending").all()
    if g:
        lec_grades = {l.id: (l.grade or "12") for l in db.query(LectureDB).all()}
        bundle_grades = {b.id: (b.grade or "12") for b in db.query(BundleDB).all()}
        pending_count = sum(
            1 for r in pending_recs
            if (bundle_grades.get(r.bundle_id, "12") if r.bundle_id else lec_grades.get(r.lecture_id, "12")) == g
        )
    else:
        pending_count = len(pending_recs)

    pending_assignments = db.query(AssignmentSubmissionDB).filter_by(status="submitted").count()

    return {
        "grade": g or "all",
        "students_total": st_q.count(),
        "students_approved": st_q.filter(StudentDB.is_approved == True).count(),
        "subjects_total": sub_q.count(),
        "lectures_total": lec_q.count(),
        "quizzes_total": quiz_q.count(),
        "pending_receipts": pending_count,
        "unanswered_questions": ques_q.count(),
        "pending_assignments": pending_assignments,
    }

@app.get("/students/")
def get_students(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    grade: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    admin: dict = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    g = normalize_grade(grade, allow_all=True)
    query = db.query(StudentDB)
    if g:
        query = query.filter(StudentDB.grade == g)
    term = (search or q or "").strip()
    if term:
        query = query.filter(
            (StudentDB.full_name.contains(term)) | (StudentDB.phone.contains(term))
        )
    students = query.order_by(StudentDB.id.desc()).offset(offset).limit(limit).all()
    progress_map = compute_bulk_students_progress(db, students)
    return [
        {
            "id": s.id,
            "full_name": s.full_name,
            "phone": s.phone,
            "parent_phone": s.parent_phone,
            "email": s.email,
            "account_type": s.account_type,
            "grade": s.grade or "12",
            "views_count": s.views_count,
            "is_approved": s.is_approved,
            "avatar_path": s.avatar_path or "",
            "completion_percent": progress_map.get(s.phone, 0),
        }
        for s in students
    ]

@app.get("/students/{student_id}/access")
def get_student_access_list(student_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    s = db.query(StudentDB).filter_by(id=student_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="الطالب غير موجود")
    lecs = {l.id: l.title for l in db.query(LectureDB).all()}
    rows = db.query(LectureAccessDB).filter_by(student_phone=s.phone).all()
    return [
        {
            "lecture_id": r.lecture_id,
            "lecture_title": lecs.get(r.lecture_id, f"محاضرة #{r.lecture_id}"),
            "expires_at": r.expires_at or 0,
            "granted_by": r.granted_by or "system",
        }
        for r in rows
    ]

@app.post("/revoke_access/")
def revoke_lecture_access(data: RevokeAccessReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    deleted = db.query(LectureAccessDB).filter_by(
        student_phone=data.student_phone, lecture_id=data.lecture_id
    ).delete()
    if not deleted:
        raise HTTPException(status_code=404, detail="لا توجد صلاحية مفعلة لهذا الطالب على هذه المحاضرة")
    log_audit(db, "revoke_access", data.student_phone, f"Revoked lecture #{data.lecture_id}")
    db.commit()
    return {"message": "تم سحب صلاحية المحاضرة من الطالب بنجاح"}

@app.post("/students/{student_id}/grade")
def update_student_grade(student_id: int, data: StudentGradeUpdate, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    s = db.query(StudentDB).filter_by(id=student_id).first()
    if not s: raise HTTPException(status_code=404, detail="غير موجود")
    s.grade = normalize_grade(data.grade, allow_all=False)
    log_audit(db, "update_student_grade", s.phone, f"New grade: {s.grade}")
    db.commit()
    return {"message": "تم تحديث الصف الدراسي للطالب"}

def _remove_uploaded_file_by_ref(file_ref: Optional[str]) -> None:
    if not file_ref or not isinstance(file_ref, str):
        return
    if not file_ref.startswith("/secure_file/"):
        return
    fname = os.path.basename(file_ref)
    if not fname:
        return
    uploads_root = os.path.abspath(UPLOADS_DIR)
    target_path = os.path.abspath(os.path.join(uploads_root, fname))
    if target_path.startswith(uploads_root + os.sep) and os.path.isfile(target_path):
        try:
            os.remove(target_path)
        except OSError:
            pass

@app.delete("/students/{student_id}")
def delete_student(student_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    s = db.query(StudentDB).filter_by(id=student_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="غير موجود")
    phone = s.phone

    # 1. جمع كافة الملفات والصور المرفوعة المرتبطة بالطالب
    files_to_remove = [s.avatar_path]
    for rec in db.query(ReceiptDB).filter_by(student_phone=phone).all():
        files_to_remove.append(getattr(rec, "image_path", None))
    for sub in db.query(AssignmentSubmissionDB).filter_by(student_phone=phone).all():
        for attr in ("file_path", "attachment_path", "image_path", "file_path_or_url"):
            files_to_remove.append(getattr(sub, attr, None))

    # 2. حذف كافة سجلات الطالب من جميع الجداول المرتبطة (الدرجات، الإيصالات، المنتدى، التقدم، إلخ)
    for mapper in Base.registry.mappers:
        model = mapper.class_
        tbl = getattr(model, "__tablename__", "")
        if model is StudentDB or "audit" in tbl:
            continue
        if hasattr(model, "student_phone"):
            for row in db.query(model).filter(model.student_phone == phone).all():
                for attr in ("image_path", "file_path", "attachment_path", "avatar_path"):
                    files_to_remove.append(getattr(row, attr, None))
            db.query(model).filter(model.student_phone == phone).delete(synchronize_session=False)
        elif hasattr(model, "phone"):
            db.query(model).filter(model.phone == phone).delete(synchronize_session=False)

    log_audit(db, "delete_student", phone, f"Deleted student {s.full_name} and all related data")
    db.delete(s)
    db.commit()

    # 3. حذف الملفات من القرص بعد نجاح الحذف من قاعدة البيانات
    for f_ref in set(files_to_remove):
        _remove_uploaded_file_by_ref(f_ref)

    record_audit_log(db, "delete_student", "/students/{student_id}")
    return {"message": "تم حذف الطالب وكافة سجلاته وملفاته المرتبطة نهائياً"}
@app.post("/approve/{student_id}")
def approve_student(student_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    s = db.query(StudentDB).filter_by(id=student_id).first()
    if not s: raise HTTPException(status_code=404, detail="غير موجود")
    s.is_approved = True
    create_student_notification(
        db,
        s.phone,
        "🎉 مرحباً بك في منصة أستاذ عبد الرحمن زويل",
        "تم تفعيل حسابك بنجاح، يمكنك الآن تصفح المحاضرات والامتحانات.",
        "info",
    )
    log_audit(db, "approve_student", s.phone, s.full_name)
    db.commit()
    record_audit_log(db, "approve_student", "/approve/{student_id}")
    return {"message": "تم التفعيل"}

@app.post("/block/{student_id}")
def block_student(student_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    s = db.query(StudentDB).filter_by(id=student_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="غير موجود")
    s.is_approved = False
    s.token_version = int(getattr(s, "token_version", 0) or 0) + 1
    log_audit(db, "block_student", s.phone, s.full_name)
    db.commit()
    return {"message": "تم الإيقاف"}
@app.post("/add_lecture/")
def add_lecture(
    title: str = Form(...),
    description: str = Form(""),
    price: int = Form(0),
    item_type: str = Form(...),
    grade: str = Form("12"),
    subject_id: Optional[int] = Form(None),
    unit_name: str = Form("الوحدة الأولى"),
    status: str = Form("published"),
    video_url: str = Form(""),
    file: Optional[UploadFile] = File(None),
    admin: dict = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    if price < 0: raise HTTPException(status_code=400, detail="السعر غير منطقي")
    if item_type not in ("video", "file"): raise HTTPException(status_code=400, detail="نوع غير معروف")
    grade_clean = normalize_grade(grade, allow_all=False)
    sub_obj = resolve_subject(db, grade_clean, subject_id)
    unit_clean = (unit_name or "").strip() or "الوحدة الأولى"
    st_clean = status if status in ("draft", "published", "archived") else "published"
    if item_type == "video" and not video_url.strip(): raise HTTPException(status_code=400, detail="رابط الفيديو مطلوب")
    if item_type == "file" and (not file or not file.filename) and not video_url.strip():
        raise HTTPException(status_code=400, detail="الملف مطلوب")

    path_or_url = video_url.strip()
    if item_type == "file" and file and file.filename:
        ext = os.path.splitext(file.filename)[1].lower()
        if ext not in ALLOWED_LECTURE_EXTS:
            raise HTTPException(status_code=400, detail="امتداد الملف غير مسموح به لأسباب أمنية")
        safe_filename = f"lecture_{generate_safe_filename(file.filename)}"
        path = os.path.join(UPLOADS_DIR, safe_filename)
        save_upload_limited(file, path, 50 * 1024 * 1024)
        path_or_url = f"/secure_file/{safe_filename}"

    lec = LectureDB(
        title=title.strip(),
        description=description,
        price=price,
        item_type=item_type,
        grade=grade_clean,
        subject_id=sub_obj.id if sub_obj else None,
        unit_name=unit_clean,
        file_path_or_url=path_or_url,
        status=st_clean,
    )
    db.add(lec)
    db.commit()
    db.refresh(lec)
    return {"message": "تم النشر", "lecture_id": lec.id}

@app.put("/lectures/{lecture_id}")
def update_lecture(lecture_id: int, data: LectureUpdateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    lec = db.query(LectureDB).filter_by(id=lecture_id).first()
    if not lec:
        raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
    if data.price < 0:
        raise HTTPException(status_code=400, detail="السعر غير منطقي")
    title_clean = (data.title or "").strip()
    if not title_clean:
        raise HTTPException(status_code=400, detail="عنوان المحاضرة مطلوب")
    grade_clean = normalize_grade(data.grade or lec.grade, allow_all=False)
    sub_obj = resolve_subject(db, grade_clean, data.subject_id)
    lec.title = title_clean
    lec.price = data.price
    lec.grade = grade_clean
    lec.subject_id = sub_obj.id if sub_obj else None
    lec.unit_name = (data.unit_name or "").strip() or "الوحدة الأولى"
    if data.status in ("draft", "published", "archived"):
        lec.status = data.status
    if data.video_url is not None and data.video_url.strip():
        lec.file_path_or_url = data.video_url.strip()
    db.commit()
    return {"message": "تم تحديث المحاضرة بنجاح"}

@app.delete("/lectures/{lecture_id}")
def delete_lecture(lecture_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    lec = db.query(LectureDB).filter_by(id=lecture_id).first()
    if not lec: raise HTTPException(status_code=404, detail="غير موجود")
    if (lec.file_path_or_url or "").startswith("/secure_file/"):
        f_path = os.path.join(UPLOADS_DIR, os.path.basename(lec.file_path_or_url))
        if os.path.exists(f_path):
            try:
                os.remove(f_path)
            except OSError:
                pass
    db.query(BundleLectureDB).filter_by(lecture_id=lecture_id).delete()
    db.query(LectureBlockDB).filter_by(lecture_id=lecture_id).delete()
    db.query(BlockProgressDB).filter_by(lecture_id=lecture_id).delete()
    db.query(LectureProgressDB).filter_by(lecture_id=lecture_id).delete()
    db.query(FavoriteLectureDB).filter_by(lecture_id=lecture_id).delete()
    db.query(AssignmentSubmissionDB).filter_by(lecture_id=lecture_id).delete()
    db.delete(lec); db.commit()
    return {"message": "تم حذف المحاضرة"}

@app.post("/generate_codes/")
def generate_codes(data: GenerateCodesReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    if data.count < 1 or data.count > 1000:
        raise HTTPException(status_code=400, detail="العدد يجب أن يكون بين 1 و 1000")
    if not db.query(LectureDB).filter_by(id=data.lecture_id).first():
        raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
    codes = []
    for _ in range(data.count):
        c = generate_random_code(8)
        db.add(CenterCodeDB(code=c, lecture_id=data.lecture_id))
        codes.append(c)
    db.commit()
    return {"message": "تم التوليد", "codes": codes}

@app.get("/codes/")
def get_all_codes(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    codes = db.query(CenterCodeDB).order_by(CenterCodeDB.id.desc()).all()
    if not g:
        return codes
    lec_grades = {l.id: (l.grade or "12") for l in db.query(LectureDB).all()}
    return [c for c in codes if lec_grades.get(c.lecture_id, "12") == g]
@app.post("/instant_activate/")
def instant_activate(data: InstantActivateReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    lec = db.query(LectureDB).filter_by(id=data.lecture_id).first()
    if not lec:
        raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
    student = db.query(StudentDB).filter_by(phone=data.student_phone).first()
    if not student:
        raise HTTPException(status_code=404, detail="رقم الطالب غير موجود في النظام")
    if (student.grade or "12") != (lec.grade or "12"):
        raise HTTPException(status_code=400, detail="هذه المحاضرة مخصصة لصف دراسي مختلف عن صف الطالب")
    grant_lecture_access_record(db, data.student_phone, data.lecture_id, duration_days=data.duration_days or 0, granted_by="admin_instant")
    create_student_notification(
        db,
        student.phone,
        "⚡ تم تفعيل محاضرة لك",
        f"قامت الإدارة بتفعيل محاضرة ({lec.title}) في حسابك.",
        "receipt",
    )
    log_audit(db, "instant_activate", student.phone, f"Lecture: {lec.title} (days={data.duration_days or 0})")
    db.commit()
    return {"message": f"تم التفعيل اللحظي للطالب {student.full_name}"}

@app.get("/pending_receipts/")
def get_pending_receipts(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    receipts = db.query(ReceiptDB).filter_by(status="pending").all()
    lecs = {l.id: l for l in db.query(LectureDB).all()}
    bundles = {b.id: b for b in db.query(BundleDB).all()}
    students = {s.phone: s for s in db.query(StudentDB).all()}
    result = []
    for r in receipts:
        if r.bundle_id:
            b_obj = bundles.get(r.bundle_id)
            item_grade = (b_obj.grade if b_obj else "12") or "12"
            item_title = f"📦 باقة: {b_obj.title}" if b_obj else "باقة محذوفة"
        else:
            lec_obj = lecs.get(r.lecture_id)
            item_grade = (lec_obj.grade if lec_obj else "12") or "12"
            item_title = lec_obj.title if lec_obj else "مجهول"
        if g and item_grade != g:
            continue
        st_obj = students.get(r.student_phone)
        result.append({
            "id": r.id,
            "student_name": st_obj.full_name if st_obj else "مجهول",
            "phone": r.student_phone,
            "lecture": item_title,
            "bundle_id": r.bundle_id,
            "grade": item_grade,
            "image": r.image_path,
        })
    return result

@app.post("/approve_receipt/{r_id}")
def approve_receipt(r_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    r = db.query(ReceiptDB).filter_by(id=r_id).first()
    if not r: raise HTTPException(status_code=404, detail="غير موجود")
    r.status = "approved"
    if r.bundle_id:
        b = db.query(BundleDB).filter_by(id=r.bundle_id).first()
        grant_bundle_access(db, r.student_phone, r.bundle_id, granted_by=f"receipt_{r_id}")
        target_label = f"باقة ({b.title})" if b else "الباقة المختارة"
        create_student_notification(
            db,
            r.student_phone,
            "✅ تم تفعيل اشتراك الباقة",
            f"تم التحقق من إيصالك وتفعيل {target_label} بالكامل.",
            "bundle",
        )
    else:
        lec = db.query(LectureDB).filter_by(id=r.lecture_id).first()
        grant_lecture_access_record(db, r.student_phone, r.lecture_id, granted_by=f"receipt_{r_id}")
        target_label = lec.title if lec else "المحاضرة المطلوبة"
        create_student_notification(
            db,
            r.student_phone,
            "✅ تم قبول إيصال الدفع",
            f"تم التحقق من إيصالك وتفعيل محاضرة ({target_label}).",
            "receipt",
        )
    log_audit(db, "approve_receipt", r.student_phone, f"Receipt #{r_id} -> {target_label}")
    db.commit()
    record_audit_log(db, "approve_receipt", "/approve_receipt/{r_id}")
    return {"message": "تم التفعيل"}

@app.post("/reject_receipt/{r_id}")
def reject_receipt(r_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    r = db.query(ReceiptDB).filter_by(id=r_id).first()
    if not r: raise HTTPException(status_code=404, detail="غير موجود")
    r.status = "rejected"
    if r.bundle_id:
        b = db.query(BundleDB).filter_by(id=r.bundle_id).first()
        target_label = f"باقة ({b.title})" if b else "الباقة"
    else:
        lec = db.query(LectureDB).filter_by(id=r.lecture_id).first()
        target_label = lec.title if lec else "المحاضرة"
    create_student_notification(
        db,
        r.student_phone,
        "❌ لم يتم التحقق من الإيصال",
        f"تم رفض إيصال الدفع الخاص بـ ({target_label}). يرجى إعادة رفع صورة واضحة أو التواصل مع الإدارة.",
        "receipt",
    )
    log_audit(db, "reject_receipt", r.student_phone, f"Receipt #{r_id}")
    db.commit()
    record_audit_log(db, "reject_receipt", "/reject_receipt/{r_id}")
    return {"message": "تم رفض الإيصال"}

@app.post("/add_quiz_draft/")
def add_quiz_draft(quiz: ManualQuizCreate, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    grade_clean = normalize_grade(quiz.grade, allow_all=False)
    sub_obj = resolve_subject(db, grade_clean, quiz.subject_id)
    unit_clean = (quiz.unit_name or "").strip() or "عام"
    q_type = quiz.quiz_type if quiz.quiz_type in ("exam", "homework") else "exam"
    q = QuizDB(
        title=quiz.title,
        duration_minutes=quiz.duration_minutes,
        grade=grade_clean,
        subject_id=sub_obj.id if sub_obj else None,
        unit_name=unit_clean,
        quiz_type=q_type,
        is_published=False,
        pass_mark=max(0, min(100, int(quiz.pass_mark or 50))),
        shuffle_questions=bool(quiz.shuffle_questions),
        due_date=int(quiz.due_date or 0),
    )
    db.add(q); db.commit(); db.refresh(q); return {"quiz_id": q.id}

@app.delete("/quizzes/{quiz_id}")
def delete_quiz(quiz_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    q = db.query(QuizDB).filter_by(id=quiz_id).first()
    if not q: raise HTTPException(status_code=404, detail="غير موجود")
    db.query(QuizQuestionDB).filter_by(quiz_id=quiz_id).delete()
    db.query(QuizAttemptDB).filter_by(quiz_id=quiz_id).delete()
    db.delete(q); db.commit()
    return {"message": "تم حذف الامتحان"}

@app.post("/generate_local_ai_quiz/")
def generate_local_ai_quiz(data: AIQuizCreate, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    if data.num_questions < 1 or data.num_questions > 100:
        raise HTTPException(status_code=400, detail="عدد الأسئلة غير صالح")
    grade_clean = normalize_grade(data.grade, allow_all=False)
    sub_obj = resolve_subject(db, grade_clean, data.subject_id)
    unit_clean = (data.unit_name or "").strip() or "عام"
    q_type = data.quiz_type if data.quiz_type in ("exam", "homework") else "exam"
    topic_clean = (data.topic or "").strip()

    bank_query = db.query(QuestionBankDB)
    if data.difficulty and data.difficulty in ("easy", "medium", "hard"):
        bank_query = bank_query.filter(QuestionBankDB.difficulty == data.difficulty)

    all_matching = bank_query.all()
    if topic_clean:
        keywords = [w for w in topic_clean.split() if len(w) >= 3]
        topic_filtered = [
            b for b in all_matching
            if topic_clean in (b.unit_name or "")
            or topic_clean in (b.question_text or "")
            or any(kw in (b.unit_name or "") or kw in (b.question_text or "") for kw in keywords)
        ]
    else:
        topic_filtered = [b for b in all_matching if (b.grade or "12") == grade_clean]

    new_quiz = QuizDB(
        title=topic_clean or "تقييم من بنك الأسئلة",
        duration_minutes=data.duration_minutes,
        grade=grade_clean,
        subject_id=sub_obj.id if sub_obj else None,
        unit_name=unit_clean,
        quiz_type=q_type,
        is_published=False,
        pass_mark=max(0, min(100, int(data.pass_mark or 50))),
        shuffle_questions=bool(data.shuffle_questions),
    )
    db.add(new_quiz); db.commit(); db.refresh(new_quiz)

    chosen_from_bank = random.sample(topic_filtered, min(len(topic_filtered), data.num_questions))
    for q_item in chosen_from_bank:
        db.add(QuizQuestionDB(
            quiz_id=new_quiz.id,
            question_type=q_item.question_type or "mcq",
            question_text=q_item.question_text,
            option_1=q_item.option_1,
            option_2=q_item.option_2,
            option_3=q_item.option_3,
            option_4=q_item.option_4,
            correct_option=q_item.correct_option,
            model_answer=q_item.model_answer or "",
            explanation=q_item.explanation or "",
            marks=q_item.marks or 1,
        ))

    remaining = data.num_questions - len(chosen_from_bank)
    if remaining > 0:
        topic_label = topic_clean or unit_clean
        templates = [
            (f"أي مما يلي يصف المفهوم الكيميائي الأساسي في ({topic_label}) بشكل صحيح؟", "تفسير التغير وفق تركيب المواد وطبيعة التفاعل", "تجاهل تركيب المواد المتفاعلة", "ثبات جميع المتغيرات دون شروط", "حدوث التفاعل دون أي تغير في المواد", 1, "يعتمد تفسير التغير الكيميائي على تركيب المواد وطبيعة التفاعل."),
            (f"عند دراسة تفاعل كيميائي في ({topic_label})، فإن تغيير تركيز مادة متفاعلة قد يؤدي إلى:", "تغير اتجاه التفاعل وفق ظروفه", "اختفاء جميع النواتج", "ثبات التفاعل في كل الظروف", "توقف حركة الجزيئات", 1, "تأثير التركيز يعتمد على طبيعة التفاعل وظروف الاتزان."),
            (f"في الحسابات الكيميائية الخاصة بـ ({topic_label})، من المهم:", "استخدام الوحدات والعلاقات الكيميائية المناسبة", "إهمال معاملات المعادلة", "خلط الكتل بالحجوم دون تحويل", "تغيير الصيغ الكيميائية اعتباطياً", 1, "تضمن الوحدات والعلاقات المناسبة صحة الحسابات الكيميائية."),
            (f"تتحدد خواص المركب في ({topic_label}) أساساً من خلال:", "تركيبه وروابطه الكيميائية", "لون الوعاء فقط", "زمن بدء التجربة فقط", "حجم العينة وحده في كل الحالات", 1, "يرتبط سلوك المركبات بتركيبها وروابطها الكيميائية."),
            (f"لرفع دقة النتائج التجريبية في ({topic_label})، يُفضّل:", "تكرار القياس واستخدام أدوات مناسبة", "إهمال معايرة الأدوات", "تغيير طريقة الحساب كل مرة", "تسجيل نتيجة واحدة دون مراجعة", 1, "تكرار القياس واستخدام أدوات مناسبة يساعدان على تحسين دقة النتائج."),
        ]
        for idx in range(remaining):
            base_q, o1, o2, o3, o4, ans, exp = templates[idx % len(templates)]
            suffix = f" ({idx + 1})" if idx >= len(templates) else ""
            db.add(QuizQuestionDB(
                quiz_id=new_quiz.id,
                question_type="mcq",
                question_text=f"{base_q}{suffix}",
                option_1=o1,
                option_2=o2,
                option_3=o3,
                option_4=o4,
                correct_option=ans,
                model_answer="",
                explanation=exp,
                marks=1,
            ))

    db.commit()
    return {"quiz_id": new_quiz.id, "message": f"تم توليد {data.num_questions} سؤال في المسودة بنجاح"}

@app.post("/add_single_question/")
def add_single_question(
    quiz_id: int = Form(...),
    question_text: str = Form(...),
    question_type: str = Form("mcq"),
    option_1: str = Form(""),
    option_2: str = Form(""),
    option_3: str = Form(""),
    option_4: str = Form(""),
    correct_option: int = Form(1),
    model_answer: str = Form(""),
    explanation: str = Form(""),
    marks: int = Form(1),
    image: Optional[UploadFile] = File(None),
    admin: dict = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    q_type = question_type if question_type in VALID_QUESTION_TYPES else "mcq"
    if q_type in ("mcq", "true_false") and correct_option not in (1, 2, 3, 4):
        raise HTTPException(status_code=400, detail="الإجابة الصحيحة يجب أن تكون من 1 إلى 4")
    if not question_text.strip():
        raise HTTPException(status_code=400, detail="نص السؤال مطلوب")

    img_path = None
    if image and image.filename:
        ext = os.path.splitext(image.filename)[1].lower()
        if image.content_type not in ["image/jpeg", "image/png", "image/webp"] or ext not in [".jpg", ".jpeg", ".png", ".webp"]:
            raise HTTPException(status_code=400, detail="صور فقط (JPG/PNG/WEBP)")
        safe_filename = f"qimg_{generate_safe_filename(image.filename)}"
        path = os.path.join(UPLOADS_DIR, safe_filename)
        save_upload_limited(image, path, 50 * 1024 * 1024)
        img_path = f"/secure_file/{safe_filename}"

    opt1 = "صح" if q_type == "true_false" else option_1
    opt2 = "خطأ" if q_type == "true_false" else option_2
    db.add(QuizQuestionDB(
        quiz_id=quiz_id,
        question_type=q_type,
        question_text=question_text.strip(),
        image_path=img_path,
        option_1=opt1,
        option_2=opt2,
        option_3="" if q_type == "true_false" else option_3,
        option_4="" if q_type == "true_false" else option_4,
        correct_option=correct_option if q_type in ("mcq", "true_false") else 0,
        model_answer=model_answer.strip(),
        explanation=explanation.strip(),
        marks=max(1, int(marks or 1)),
    ))
    db.commit(); return {"message": "تم الإضافة"}

@app.post("/edit_question/{q_id}")
def edit_question(q_id: int, data: QuestionUpdate, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    q = db.query(QuizQuestionDB).filter_by(id=q_id).first()
    if not q: raise HTTPException(status_code=404, detail="غير موجود")
    if (q.question_type or "mcq") in ("mcq", "true_false") and data.correct_option not in (1, 2, 3, 4):
        raise HTTPException(status_code=400, detail="الإجابة الصحيحة يجب أن تكون من 1 إلى 4")
    q.question_text = data.question_text
    q.option_1 = data.option_1
    q.option_2 = data.option_2
    q.option_3 = data.option_3
    q.option_4 = data.option_4
    q.correct_option = data.correct_option
    if data.model_answer is not None:
        q.model_answer = data.model_answer
    if data.explanation is not None:
        q.explanation = data.explanation
    if data.marks is not None:
        q.marks = max(1, int(data.marks))
    db.commit()
    return {"message": "تم التعديل"}

@app.post("/publish_quiz/{quiz_id}")
def publish_quiz(quiz_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    q = db.query(QuizDB).filter_by(id=quiz_id).first()
    if not q: raise HTTPException(status_code=404, detail="غير موجود")
    if db.query(QuizQuestionDB).filter_by(quiz_id=quiz_id).count() == 0:
        raise HTTPException(status_code=400, detail="لا يمكن نشر امتحان بدون أسئلة")
    q.is_published = True
    db.commit()
    return {"message": "تم نشر الامتحان!"}

@app.post("/answer_question/{q_id}")
def answer_question(q_id: int, ans: AnswerCreate, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    q = db.query(QuestionDB).filter_by(id=q_id).first()
    if not q: raise HTTPException(status_code=404, detail="غير موجود")
    q.answer_text += f"\n\n👨‍🏫 أستاذ عبد الرحمن زويل:\n{ans.answer_text}"
    q.needs_teacher = False
    if q.student_phone:
        create_student_notification(
            db,
            q.student_phone,
            "👨‍🏫 رد جديد من أستاذ عبد الرحمن زويل",
            f"تمت الإجابة على سؤالك في المنتدى: {q.question_text[:60]}",
            "forum",
        )
    db.commit()
    return {"message": "تم الرد"}

@app.get("/student_lectures/")
def get_student_lectures(
    request: Request,
    subject_id: Optional[int] = Query(None),
    student: dict = Depends(get_current_student),
    db: Session = Depends(get_db)
):
    raw_token = request.headers.get("Authorization", "").replace("Bearer ", "")
    st_grade = student.get("grade") or "12"
    subs = {s.id: s for s in db.query(SubjectDB).filter_by(grade=st_grade).all()}
    lec_q = db.query(LectureDB).filter(LectureDB.grade == st_grade, LectureDB.status == "published")
    if subject_id is not None:
        lec_q = lec_q.filter(LectureDB.subject_id == subject_id)
    all_lecs = lec_q.all()
    progress_map = {
        p.lecture_id: p
        for p in db.query(LectureProgressDB).filter_by(student_phone=student["phone"]).all()
    }
    fav_ids = {
        f.lecture_id
        for f in db.query(FavoriteLectureDB).filter_by(student_phone=student["phone"]).all()
    }
    blocks_count_map = defaultdict(int)
    for b_lec_id, in db.query(LectureBlockDB.lecture_id).filter(LectureBlockDB.status == "published").all():
        blocks_count_map[b_lec_id] += 1

    result = []
    for l in all_lecs:
        sub_obj = subs.get(l.subject_id)
        if sub_obj and not sub_obj.is_active:
            continue
        is_unlocked = has_valid_lecture_access(db, student["phone"], l)
        safe_url = l.file_path_or_url
        if not is_unlocked:
            safe_url = "#"
        elif l.item_type == "file" and safe_url.startswith("/secure_file/"):
            safe_url = build_secure_file_url(safe_url, raw_token=raw_token)
        prog = progress_map.get(l.id)
        result.append({
            "id": l.id,
            "title": l.title,
            "description": l.description or "",
            "price": l.price,
            "type": l.item_type,
            "grade": l.grade or "12",
            "subject_id": l.subject_id,
            "subject_name": sub_obj.name if sub_obj else "الكيمياء",
            "unit_name": l.unit_name or "الوحدة الأولى",
            "url": safe_url,
            "is_unlocked": is_unlocked,
            "is_completed": bool(prog.is_completed) if prog else False,
            "last_position_seconds": int(prog.last_position_seconds) if prog else 0,
            "is_favorite": l.id in fav_ids,
            "blocks_count": blocks_count_map.get(l.id, 0),
        })
    return result

@app.get("/lectures/")
def get_lectures_admin(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    subs = {s.id: s.name for s in db.query(SubjectDB).all()}
    blocks_count_map = defaultdict(int)
    for b_lec_id, in db.query(LectureBlockDB.lecture_id).all():
        blocks_count_map[b_lec_id] += 1
    q = db.query(LectureDB)
    if g:
        q = q.filter(LectureDB.grade == g)
    return [
        {
            "id": l.id,
            "title": l.title,
            "description": l.description,
            "price": l.price,
            "item_type": l.item_type,
            "grade": l.grade or "12",
            "subject_id": l.subject_id,
            "subject_name": subs.get(l.subject_id, "الكيمياء"),
            "unit_name": l.unit_name or "الوحدة الأولى",
            "file_path_or_url": l.file_path_or_url,
            "status": l.status or "published",
            "blocks_count": blocks_count_map.get(l.id, 0),
        }
        for l in q.all()
    ]

FILE_TOKEN_TTL_SECONDS = 1800  # صلاحية رابط الملف الواحد: 30 دقيقة فقط

def create_file_access_token(filename: str, phone: str, role: str, tv: int = 0) -> str:
    now_ts = int(time.time())
    payload = {
        "sub": phone,
        "role": role,
        "purpose": "file_access",
        "fn": os.path.basename(filename),
        "tv": int(tv or 0),
        "iat": now_ts,
        "exp": now_ts + FILE_TOKEN_TTL_SECONDS,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def build_secure_file_url(
    file_ref: Optional[str],
    phone: str = "",
    role: str = "student",
    tv: int = 0,
    raw_token: Optional[str] = None,
) -> str:
    if not file_ref or not isinstance(file_ref, str):
        return file_ref or ""
    if not file_ref.startswith("/secure_file/"):
        return file_ref
    clean_path = file_ref.split("?", 1)[0]
    fname = os.path.basename(clean_path)
    if not fname:
        return file_ref
    if raw_token and not phone:
        try:
            _p = jwt.decode(raw_token, SECRET_KEY, algorithms=[ALGORITHM])
            phone = _p.get("sub") or ""
            role = _p.get("role") or "student"
            tv = int(_p.get("tv") or (ADMIN_TOKEN_VERSION if role == "admin" else 0))
        except JWTError:
            pass
    if not phone:
        return file_ref
    f_token = create_file_access_token(fname, phone=phone, role=role, tv=tv)
    return f"/secure_file/{fname}?token={f_token}"

def _authorize_secure_file_request(
    request: Request,
    filename: str,
    token: Optional[str],
    db: Session,
) -> dict:
    auth_header = request.headers.get("Authorization", "")
    is_query_token = not auth_header.startswith("Bearer ")
    raw_token = auth_header.replace("Bearer ", "") if not is_query_token else token
    if not raw_token:
        raise HTTPException(status_code=401, detail="غير مصرح")
    try:
        payload = jwt.decode(raw_token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="رابط الملف منتهي الصلاحية أو غير صالح")

    phone: Optional[str] = payload.get("sub")
    role: Optional[str] = payload.get("role")
    if not phone or role not in ("student", "admin"):
        raise HTTPException(status_code=401, detail="التوكن غير صالح")

    purpose = payload.get("purpose")
    if purpose == "file_access":
        if payload.get("fn") != filename:
            raise HTTPException(status_code=403, detail="هذا الرابط مخصص لملف آخر ولا يصلح لهذا الملف")
    elif purpose is not None:
        raise HTTPException(status_code=401, detail="نوع التوكن غير صالح")

    token_tv = payload.get("tv")
    if role == "admin":
        if token_tv is None or int(token_tv) != get_admin_token_version():
            raise HTTPException(status_code=401, detail="انتهت صلاحية جلسة الإدارة")
        return {"phone": phone, "role": "admin"}
    st_obj = db.query(StudentDB).filter_by(phone=phone).first()
    if not st_obj or not st_obj.is_approved:
        raise HTTPException(status_code=403, detail="حسابك موقوف أو قيد المراجعة")
    current_tv = int(getattr(st_obj, "token_version", 0) or 0)
    if (token_tv is not None and int(token_tv) != current_tv) or (token_tv is None and current_tv > 0):
        raise HTTPException(status_code=401, detail="انتهت صلاحية الجلسة، يرجى تسجيل الدخول")

    return {"phone": phone, "role": "student", "student_obj": st_obj}

@app.get("/secure_file/{filename}")
def secure_file(
    filename: str,
    request: Request,
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    if ".." in filename or "/" in filename or "\\" in filename:
        raise HTTPException(status_code=400, detail="مسار غير صالح")

    uploads_root = os.path.abspath(UPLOADS_DIR)
    file_path = os.path.abspath(os.path.join(uploads_root, filename))
    if not file_path.startswith(uploads_root + os.sep) or not os.path.isfile(file_path):
        raise HTTPException(status_code=404, detail="الملف غير موجود")

    user = _authorize_secure_file_request(request, filename, token, db)

    if user["role"] == "student":
        st_obj = user["student_obj"]
        st_grade = (st_obj.grade or "12")

        if filename.startswith("receipt_"):
            rec = db.query(ReceiptDB).filter(
                ReceiptDB.image_path.contains(filename),
                ReceiptDB.student_phone == user["phone"]
            ).first()
            if not rec:
                raise HTTPException(status_code=403, detail="غير مصرح")
            return FileResponse(file_path)

        if filename.startswith("avatar_"):
            if (st_obj.avatar_path or "") != f"/secure_file/{filename}":
                raise HTTPException(status_code=403, detail="غير مصرح")
            return FileResponse(file_path)

        if filename.startswith("assign_"):
            asub = db.query(AssignmentSubmissionDB).filter(
                AssignmentSubmissionDB.file_path.contains(filename),
                AssignmentSubmissionDB.student_phone == user["phone"]
            ).first()
            if not asub:
                raise HTTPException(status_code=403, detail="غير مصرح")
            return FileResponse(file_path)

        if filename.startswith("forum_"):
            return FileResponse(file_path)

        lec = db.query(LectureDB).filter(LectureDB.file_path_or_url.contains(filename)).first()
        if lec:
            if (lec.grade or "12") != st_grade or not has_valid_lecture_access(db, user["phone"], lec):
                raise HTTPException(status_code=403, detail="غير مصرح")
            return FileResponse(file_path)

        blk = db.query(LectureBlockDB).filter(LectureBlockDB.content_ref.contains(filename)).first()
        if blk:
            parent_lec = db.query(LectureDB).filter_by(id=blk.lecture_id).first()
            if not parent_lec or (parent_lec.grade or "12") != st_grade or not has_valid_lecture_access(db, user["phone"], parent_lec):
                raise HTTPException(status_code=403, detail="غير مصرح")
            return FileResponse(file_path)

        raise HTTPException(status_code=403, detail="غير مصرح بالوصول لهذا الملف")

    return FileResponse(file_path)
@app.get("/download_lecture/{lecture_id}")
def download_lecture(
    lecture_id: int,
    request: Request,
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    lec = db.query(LectureDB).filter_by(id=lecture_id).first()
    if not lec or lec.item_type != "file":
        raise HTTPException(status_code=404, detail="الملف غير موجود")
    if not (lec.file_path_or_url or "").startswith("/secure_file/"):
        raise HTTPException(status_code=403, detail="مسار ملف غير مسموح به")

    filename = os.path.basename(lec.file_path_or_url.split("?", 1)[0])
    uploads_root = os.path.abspath(UPLOADS_DIR)
    file_path = os.path.abspath(os.path.join(uploads_root, filename))
    if not file_path.startswith(uploads_root + os.sep) or not os.path.isfile(file_path):
        raise HTTPException(status_code=404, detail="الملف غير موجود")

    user = _authorize_secure_file_request(request, filename, token, db)
    if user["role"] == "student":
        st_obj = user["student_obj"]
        st_grade = (st_obj.grade or "12")
        if (lec.grade or "12") != st_grade:
            raise HTTPException(status_code=403, detail="غير مصرح بالوصول لمحتوى صف دراسي آخر")
        if not has_valid_lecture_access(db, user["phone"], lec):
            raise HTTPException(status_code=403, detail="غير مصرح")

    return FileResponse(file_path)

@app.post("/redeem_code/")
def redeem_code(data: RedeemReq, student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    raw_code = (data.code or "").strip()
    if not raw_code:
        raise HTTPException(status_code=400, detail="يرجى إدخال الكود أولاً")
    upper_code = raw_code.upper()

    code_entry = (
        db.query(CenterCodeDB).filter_by(code=raw_code, is_used=False).first()
        or db.query(CenterCodeDB).filter_by(code=upper_code, is_used=False).first()
    )
    if code_entry:
        lec = db.query(LectureDB).filter_by(id=code_entry.lecture_id).first()
        if lec and (lec.grade or "12") != (student.get("grade") or "12"):
            raise HTTPException(status_code=403, detail="هذا الكود خاص بصف دراسي آخر")

        claimed = (
            db.query(CenterCodeDB)
            .filter(CenterCodeDB.id == code_entry.id, CenterCodeDB.is_used.is_(False))
            .update({"is_used": True, "used_by": student["phone"]}, synchronize_session=False)
        )
        if claimed != 1:
            db.rollback()
            raise HTTPException(status_code=400, detail="كود غير صحيح أو مستخدم مسبقاً")

        grant_lecture_access_record(db, student["phone"], code_entry.lecture_id, granted_by=f"code_{code_entry.code}")
        if lec:
            create_student_notification(
                db,
                student["phone"],
                "🎟️ تم تفعيل المحاضرة بالكود",
                f"تم فتح محاضرة ({lec.title}) بنجاح.",
                "receipt",
            )
        db.commit()
        return {"message": "تم التفعيل!"}

    bundle_code = (
        db.query(BundleCodeDB).filter_by(code=raw_code, is_used=False).first()
        or db.query(BundleCodeDB).filter_by(code=upper_code, is_used=False).first()
    )
    if bundle_code:
        bundle = db.query(BundleDB).filter_by(id=bundle_code.bundle_id).first()
        if not bundle:
            raise HTTPException(status_code=404, detail="الباقة المرتبطة بالكود غير موجودة")
        if (bundle.grade or "12") != (student.get("grade") or "12"):
            raise HTTPException(status_code=403, detail="كود الباقة هذا خاص بصف دراسي آخر")

        claimed = (
            db.query(BundleCodeDB)
            .filter(BundleCodeDB.id == bundle_code.id, BundleCodeDB.is_used.is_(False))
            .update({"is_used": True, "used_by": student["phone"]}, synchronize_session=False)
        )
        if claimed != 1:
            db.rollback()
            raise HTTPException(status_code=400, detail="كود غير صحيح أو مستخدم مسبقاً")

        grant_bundle_access(db, student["phone"], bundle.id, granted_by=f"bcode_{bundle_code.code}")
        create_student_notification(
            db,
            student["phone"],
            "📦 تم تفعيل الباقة بالكود",
            f"تم فتح جميع محاضرات باقة ({bundle.title}) بنجاح.",
            "bundle",
        )
        db.commit()
        return {"message": f"تم تفعيل باقة ({bundle.title}) بنجاح!"}

    raise HTTPException(status_code=400, detail="كود غير صحيح أو مستخدم مسبقاً")

@app.post("/upload_receipt/")
def upload_receipt(
    lecture_id: Optional[int] = Form(None),
    bundle_id: Optional[int] = Form(None),
    file: UploadFile = File(...),
    student: dict = Depends(get_current_student),
    db: Session = Depends(get_db)
):
    if bundle_id is not None:
        bundle = db.query(BundleDB).filter_by(id=bundle_id).first()
        if not bundle:
            raise HTTPException(status_code=404, detail="الباقة غير موجودة")
        if (bundle.grade or "12") != (student.get("grade") or "12"):
            raise HTTPException(status_code=403, detail="هذه الباقة مخصصة لصف دراسي آخر")
        target_desc = f"باقة: {bundle.title}"
        save_lec_id = 0
        save_bundle_id = bundle_id
    else:
        if lecture_id is None:
            raise HTTPException(status_code=400, detail="يجب تحديد المحاضرة أو الباقة")
        lec = db.query(LectureDB).filter_by(id=lecture_id).first()
        if not lec:
            raise HTTPException(status_code=404, detail="المحاضرة غير موجودة")
        if (lec.grade or "12") != (student.get("grade") or "12"):
            raise HTTPException(status_code=403, detail="هذه المحاضرة مخصصة لصف دراسي آخر")
        target_desc = f"محاضرة: {lec.title}"
        save_lec_id = lecture_id
        save_bundle_id = None

    ext = os.path.splitext(file.filename or "")[1].lower()
    if file.content_type not in ["image/jpeg", "image/png", "image/webp"] or ext not in [".jpg", ".jpeg", ".png", ".webp"]:
        raise HTTPException(status_code=400, detail="يجب رفع صور فقط (JPG/PNG/WEBP)")

    content = _read_upload_bounded(
        file,
        10 * 1024 * 1024,
        "حجم الصورة يتجاوز 10 ميجابايت",
    )

    safe_filename = f"receipt_{generate_safe_filename(file.filename)}"
    path = os.path.join(UPLOADS_DIR, safe_filename)
    with open(path, "wb") as buffer:
        buffer.write(content)
    db.add(ReceiptDB(
        student_phone=student["phone"],
        lecture_id=save_lec_id,
        bundle_id=save_bundle_id,
        image_path=f"/secure_file/{safe_filename}",
    ))
    db.commit()
    notify_admin_telegram(
        f"🧾 إيصال دفع جديد:\nالطالب: {student.get('full_name', '')} ({student['phone']})\nالمطلوب: {target_desc}"
    )
    return {"message": "تم الإرسال للإدارة."}
@app.post("/start_quiz/{quiz_id}")
def start_quiz_attempt(quiz_id: int, current_user: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    quiz = db.query(QuizDB).filter_by(id=quiz_id, is_published=True).first()
    if not quiz:
        raise HTTPException(status_code=404, detail="الامتحان غير متاح")
    if (quiz.grade or "12") != (current_user.get("grade") or "12"):
        raise HTTPException(status_code=403, detail="هذا الامتحان غير مخصص لصفك الدراسي")
    attempt = db.query(QuizAttemptDB).filter_by(student_phone=current_user["phone"], quiz_id=quiz_id).first()
    if not attempt:
        attempt = QuizAttemptDB(student_phone=current_user["phone"], quiz_id=quiz_id, started_at=int(time.time()), draft_answers='{"answers":{},"essay_answers":{}}')
        db.add(attempt)
        db.commit()
    try:
        parsed_draft = json.loads(attempt.draft_answers or "{}")
        if not isinstance(parsed_draft, dict):
            parsed_draft = {}
    except Exception:
        parsed_draft = {}
    return {
        "started_at": attempt.started_at,
        "duration_minutes": quiz.duration_minutes,
        "draft_answers": parsed_draft,
    }

@app.post("/submit_quiz/")
def submit_quiz(data: QuizSubmitReq, current_user: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    with SUBMIT_LOCK:
        student = db.query(StudentDB).filter(StudentDB.phone == current_user["phone"]).first()
        quiz = db.query(QuizDB).filter(QuizDB.id == data.quiz_id).first()
        if not quiz or not quiz.is_published:
            raise HTTPException(status_code=400, detail="الامتحان غير متاح")
        if (quiz.grade or "12") != (student.grade or "12"):
            raise HTTPException(status_code=403, detail="هذا الامتحان غير مخصص لصفك الدراسي")

        now_ts = int(time.time())
        attempt = db.query(QuizAttemptDB).filter_by(student_phone=student.phone, quiz_id=quiz.id).first()
        if attempt:
            elapsed = now_ts - attempt.started_at
            if elapsed > (quiz.duration_minutes * 60) + 30:
                raise HTTPException(status_code=400, detail="انتهى الوقت المحدد للامتحان")

        if db.query(GradeDB).filter_by(student_phone=student.phone, quiz_id=quiz.id).first():
            raise HTTPException(status_code=400, detail="لقد قمت بتسليم هذا الامتحان مسبقاً! لا يمكنك الإعادة.")

        qs = db.query(QuizQuestionDB).filter(QuizQuestionDB.quiz_id == data.quiz_id).all()
        if not qs:
            raise HTTPException(status_code=400, detail="لا توجد أسئلة")

        total_marks = 0
        earned_marks = 0
        manual_count = 0
        details = []
        answers_map = data.answers or {}
        essay_map = data.essay_answers or {}

        for q in qs:
            q_type = q.question_type or "mcq"
            q_marks = max(1, int(q.marks or 1))
            total_marks += q_marks

            if q_type in ("essay", "short_answer"):
                manual_count += 1
                student_text = str(essay_map.get(str(q.id), "") or "").strip()
                details.append({
                    "type": q_type,
                    "q": q.question_text,
                    "text_ans": student_text,
                    "model_ans": q.model_answer or "",
                    "explanation": q.explanation or "",
                    "marks": q_marks,
                })
            else:
                raw_sel = answers_map.get(str(q.id), 0)
                try:
                    sel = int(raw_sel) if raw_sel is not None else 0
                except (ValueError, TypeError):
                    sel = 0
                if sel not in (0, 1, 2, 3, 4):
                    raise HTTPException(status_code=400, detail="إجابة غير صالحة")
                if sel == q.correct_option:
                    earned_marks += q_marks
                details.append({
                    "type": q_type,
                    "q": q.question_text,
                    "sel": sel,
                    "cor": q.correct_option,
                    "opts": [q.option_1, q.option_2, q.option_3, q.option_4],
                    "explanation": q.explanation or "",
                    "marks": q_marks,
                })

        is_late = bool(quiz.due_date and quiz.due_date > 0 and now_ts > quiz.due_date)
        if manual_count > 0:
            score_str = f"قيد تصحيح المقالي ({earned_marks}/{total_marks} + {manual_count} مقالي)"
            needs_grading = True
        else:
            pct = int(round((earned_marks / total_marks) * 100)) if total_marks > 0 else 0
            status_tag = "ناجح" if pct >= (quiz.pass_mark or 50) else "يحتاج مراجعة"
            late_tag = " - متأخر" if is_late else ""
            score_str = f"{earned_marks} من {total_marks} ({pct}%) [{status_tag}{late_tag}]"
            needs_grading = False

        full_details = json.dumps({"quiz_id": quiz.id, "answers": details}, ensure_ascii=False)
        try:
            db.add(GradeDB(
                student_name=student.full_name,
                student_phone=student.phone,
                quiz_id=quiz.id,
                quiz_title=quiz.title,
                score=score_str,
                details=full_details,
                needs_grading=needs_grading,
                is_late=is_late,
            ))
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=400, detail="لقد قمت بتسليم هذا الامتحان مسبقاً! لا يمكنك الإعادة.")
        if needs_grading:
            notify_admin_telegram(
                f"✍️ تسليم مقالي بانتظار التصحيح:\nالطالب: {student.full_name}\nالتقييم: {quiz.title}"
            )
        return {"message": "تم التصحيح", "score": score_str, "is_late": is_late}

@app.get("/student/weak_topics")
def get_student_weak_topics(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    grades = db.query(GradeDB).filter_by(student_phone=student["phone"]).all()
    wrong_items = []
    seen_q = set()
    for g in grades:
        try:
            parsed = json.loads(g.details or "{}")
            ans_list = parsed if isinstance(parsed, list) else parsed.get("answers", [])
            for a in ans_list:
                if a.get("type", "mcq") in ("mcq", "true_false") and a.get("sel") != a.get("cor"):
                    q_txt = (a.get("q") or "").strip()
                    if q_txt and q_txt not in seen_q:
                        seen_q.add(q_txt)
                        opts = a.get("opts") or ["", "", "", ""]
                        cor_idx = int(a.get("cor") or 1) - 1
                        sel_idx = int(a.get("sel") or 0) - 1
                        wrong_items.append({
                            "quiz_title": g.quiz_title,
                            "question": q_txt,
                            "your_answer": opts[sel_idx] if 0 <= sel_idx < len(opts) else "لم تجب",
                            "correct_answer": opts[cor_idx] if 0 <= cor_idx < len(opts) else "",
                            "explanation": a.get("explanation") or "",
                        })
        except Exception:
            pass
    return {"count": len(wrong_items), "items": wrong_items}

@app.get("/student/mistakes/")
def get_student_mistakes_alias(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    data = get_student_weak_topics(student=student, db=db)
    return [
        {
            "quiz_title": item["quiz_title"],
            "question": item["question"],
            "selected_text": item["your_answer"],
            "correct_text": item["correct_answer"],
            "explanation": item["explanation"],
        }
        for item in data["items"]
    ]

@app.get("/student/unit_mastery")
def get_student_unit_mastery(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    grades = db.query(GradeDB).filter_by(student_phone=student["phone"]).all()
    quizzes = {q.id: (q.unit_name or "عام") for q in db.query(QuizDB).all()}
    unit_stats: Dict[str, dict] = {}
    for g in grades:
        u_name = quizzes.get(g.quiz_id, "عام")
        m = re.search(r"\((\d+)%\)", g.score or "")
        if not m:
            continue
        pct = int(m.group(1))
        if u_name not in unit_stats:
            unit_stats[u_name] = {"unit_name": u_name, "attempts": 0, "sum_pct": 0}
        unit_stats[u_name]["attempts"] += 1
        unit_stats[u_name]["sum_pct"] += pct

    out = []
    for u in unit_stats.values():
        avg = round(u["sum_pct"] / u["attempts"], 1) if u["attempts"] > 0 else 0
        level = "ممتاز" if avg >= 85 else ("جيد جداً" if avg >= 70 else ("مقبول" if avg >= 50 else "يحتاج تركيز"))
        out.append({
            "unit_name": u["unit_name"],
            "attempts": u["attempts"],
            "mastery_percent": avg,
            "level": level,
        })
    out.sort(key=lambda x: x["mastery_percent"])
    return out

@app.post("/student/remediation_quiz")
def create_student_remediation_quiz(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    grades = db.query(GradeDB).filter_by(student_phone=student["phone"]).all()
    wrong_bank = []
    seen_q = set()
    for g in grades:
        try:
            parsed = json.loads(g.details or "{}")
            ans_list = parsed if isinstance(parsed, list) else parsed.get("answers", [])
            for a in ans_list:
                if a.get("type", "mcq") in ("mcq", "true_false") and a.get("sel") != a.get("cor"):
                    q_txt = (a.get("q") or "").strip()
                    if q_txt and q_txt not in seen_q:
                        seen_q.add(q_txt)
                        wrong_bank.append(a)
        except Exception:
            pass
    if not wrong_bank:
        raise HTTPException(status_code=400, detail="ممتاز! لا توجد أخطاء سابقة مسجلة لإنشاء اختبار علاجي منها.")

    st_grade = student.get("grade") or "12"
    rem_quiz = QuizDB(
        title=f"🎯 اختبار علاجي مخصص ({student['full_name']})",
        duration_minutes=max(10, len(wrong_bank) * 2),
        grade=st_grade,
        unit_name="مراجعة الأخطاء",
        quiz_type="remedial",
        is_published=True,
        pass_mark=70,
    )
    db.add(rem_quiz)
    db.commit()
    db.refresh(rem_quiz)

    for a in wrong_bank[:15]:
        opts = a.get("opts") or ["", "", "", ""]
        db.add(QuizQuestionDB(
            quiz_id=rem_quiz.id,
            question_type=a.get("type", "mcq"),
            question_text=a.get("q", ""),
            option_1=opts[0] if len(opts) > 0 else "",
            option_2=opts[1] if len(opts) > 1 else "",
            option_3=opts[2] if len(opts) > 2 else "",
            option_4=opts[3] if len(opts) > 3 else "",
            correct_option=int(a.get("cor") or 1),
            explanation=a.get("explanation") or "",
            marks=1,
        ))
    db.commit()
    return {"message": "تم إنشاء الاختبار العلاجي بنجاح", "quiz_id": rem_quiz.id, "title": rem_quiz.title, "duration_minutes": rem_quiz.duration_minutes}

@app.post("/student/remedial_quiz/")
def create_student_remedial_quiz_alias(student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    return create_student_remediation_quiz(student=student, db=db)

@app.post("/student/ai_tutor")
def student_ai_tutor(data: AiTutorReq, student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    q_text = (data.question or "").strip()
    if not q_text or len(q_text) < 3:
        raise HTTPException(status_code=400, detail="اكتب سؤالك بوضوح أولاً")

    now = time.time()
    if len(AI_TUTOR_USAGE) > 5000:
        stale_phones = [
            ph for ph, ts_list in list(AI_TUTOR_USAGE.items())
            if not ts_list or (now - max(ts_list)) >= 86400
        ]
        for ph in stale_phones:
            AI_TUTOR_USAGE.pop(ph, None)

    recent_usage = [t for t in AI_TUTOR_USAGE.get(student["phone"], []) if now - t < 86400]
    if recent_usage:
        AI_TUTOR_USAGE[student["phone"]] = recent_usage
    else:
        AI_TUTOR_USAGE.pop(student["phone"], None)

    if len(recent_usage) >= 15:
        raise HTTPException(status_code=429, detail="استهلكت الحد اليومي للمساعد الذكي (15 سؤالاً يومياً)")
    AI_TUTOR_USAGE.setdefault(student["phone"], []).append(now)

    st_grade = student.get("grade") or "12"
    lecs = db.query(LectureDB).filter_by(grade=st_grade, status="published").all()
    context_lines = [f"- {l.title} ({l.unit_name}): {l.description or ''}" for l in lecs[:12]]
    curriculum_context = "\n".join(context_lines) if context_lines else "منهج الكيمياء للثانوية العامة"

    if GEMINI_API_KEY:
        try:
            prompt = (
                f"أنت مدرس كيمياء لطلاب {GRADE_LABELS.get(st_grade, 'الثانوية العامة')} وفق المنهج المصري للثانوية العامة "
                f"في منصة أستاذ عبد الرحمن زويل.\n"
                f"سياق المحاضرات المعتمدة:\n{curriculum_context}\n\n"
                f"سؤال الطالب: {q_text}\n"
                f"أجب باللغة العربية بشكل مبسط ومنظم ومباشر، واذكر إن كانت الإجابة مرتبطة بإحدى المحاضرات المذكورة."
            )
            resp = requests.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={GEMINI_API_KEY}",
                json={"contents": [{"parts": [{"text": prompt}]}]},
                timeout=12,
            )
            if resp.ok:
                rj = resp.json()
                ans = rj["candidates"][0]["content"]["parts"][0]["text"]
                return {"answer": ans, "source": "gemini_curriculum"}
        except Exception:
            pass

    keywords = [w for w in q_text.split() if len(w) >= 3]
    matched_lecs = [
        l.title for l in lecs
        if any(kw in (l.title or "") or kw in (l.unit_name or "") or kw in (l.description or "") for kw in keywords)
    ]
    matched_bank = [
        b for b in db.query(QuestionBankDB).filter_by(grade=st_grade).all()
        if any(kw in (b.question_text or "") or kw in (b.unit_name or "") for kw in keywords)
    ][:2]

    reply_parts = ["💡 **ملخص إرشادي من سياق المنهج:**"]
    if matched_lecs:
        reply_parts.append(f"📚 المحاضرات المرتبطة بسؤالك: {', '.join(matched_lecs[:3])}.")
    if matched_bank:
        for b in matched_bank:
            opts = [b.option_1, b.option_2, b.option_3, b.option_4]
            cor_txt = opts[b.correct_option - 1] if 1 <= b.correct_option <= 4 else ""
            reply_parts.append(f"• مثال من بنك الأسئلة: {b.question_text}\n  الإجابة: {cor_txt} ({b.explanation or ''})")
    if not matched_lecs and not matched_bank:
        reply_parts.append("لم أجد تطابقاً حرفياً في عناوين المحاضرات؛ يمكنك طرح سؤالك في تبويب (المنتدى) وسيقوم أستاذ عبد الرحمن زويل بالرد التفصيلي عليك.")
    return {"answer": "\n\n".join(reply_parts), "source": "local_curriculum"}

@app.post("/ai/tutor/")
def student_ai_tutor_alias(data: AiTutorReq, student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    return student_ai_tutor(data=data, student=student, db=db)

@app.post("/grade_essay/{grade_id}")
def grade_essay_submission(grade_id: int, data: ManualGradeSubmitReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = db.query(GradeDB).filter_by(id=grade_id).first()
    if not g:
        raise HTTPException(status_code=404, detail="السجل غير موجود")
    final_clean = (data.final_score or "").strip()
    if not final_clean:
        raise HTTPException(status_code=400, detail="يرجى كتابة الدرجة النهائية")
    old_score = g.score
    g.score = final_clean
    g.needs_grading = False
    try:
        parsed = json.loads(g.details or "{}")
        if isinstance(parsed, dict):
            parsed["teacher_note"] = (data.teacher_note or "").strip()
            g.details = json.dumps(parsed, ensure_ascii=False)
    except Exception:
        pass
    create_student_notification(
        db,
        g.student_phone,
        "📝 تم تصحيح سؤالك المقالي",
        f"تم اعتماد درجتك في ({g.quiz_title}): {final_clean}",
        "grade",
    )
    log_audit(db, "grade_essay", g.student_phone, f"Grade #{grade_id}: {old_score} -> {final_clean}")
    db.commit()
    return {"message": "تم اعتماد الدرجة النهائية للطالب"}

@app.post("/reset_grade/{grade_id}")
def reset_student_grade(grade_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = db.query(GradeDB).filter_by(id=grade_id).first()
    if not g:
        raise HTTPException(status_code=404, detail="السجل غير موجود")
    if g.quiz_id:
        db.query(QuizAttemptDB).filter_by(student_phone=g.student_phone, quiz_id=g.quiz_id).delete()
    log_audit(db, "reset_grade", g.student_phone, f"Reset quiz {g.quiz_title}")
    db.delete(g)
    db.commit()
    return {"message": "تم السماح للطالب بإعادة المحاولة بنجاح"}

@app.post("/ask_question/")
def ask_question(request: Request, question_text: str = Form(...), image: Optional[UploadFile] = File(None), student: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    check_rate_limit(f"forum-q:{get_client_ip(request)}", max_attempts=5, window_sec=60)
    if not question_text.strip():
        raise HTTPException(status_code=400, detail="السؤال فارغ")
    s_info = db.query(StudentDB).filter_by(phone=student["phone"]).first()
    img_path = None
    if image and image.filename:
        ext = os.path.splitext(image.filename)[1].lower()
        if image.content_type not in ["image/jpeg", "image/png", "image/webp"] or ext not in [".jpg", ".jpeg", ".png", ".webp"]:
            raise HTTPException(status_code=400, detail="صور فقط (JPG/PNG/WEBP)")
        safe_filename = f"forum_{generate_safe_filename(image.filename)}"
        path = os.path.join(UPLOADS_DIR, safe_filename)
        save_upload_limited(image, path, 5 * 1024 * 1024)
        img_path = f"/secure_file/{safe_filename}"

    auto_reply = "🤖 تم استلام سؤالك. سيقوم المستر بالمراجعة والرد التفصيلي قريباً."
    st_grade = s_info.grade or "12"
    db.add(QuestionDB(
        student_name=s_info.full_name,
        student_phone=student["phone"],
        grade=st_grade,
        question_text=question_text,
        image_path=img_path,
        answer_text=auto_reply,
        needs_teacher=True
    ))
    db.commit()
    notify_admin_telegram(
        f"❓ سؤال جديد في المنتدى:\nالطالب: {s_info.full_name} ({GRADE_LABELS.get(st_grade, st_grade)})\nالسؤال: {question_text.strip()[:120]}"
    )
    return {"message": "تم الإرسال!"}

@app.get("/quizzes/")
def get_quizzes_common(grade: Optional[str] = Query(None), user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    subs = {s.id: s for s in db.query(SubjectDB).all()}
    if user["role"] == "admin":
        g = normalize_grade(grade, allow_all=True)
        q = db.query(QuizDB)
        if g:
            q = q.filter(QuizDB.grade == g)
        items = q.all()
    else:
        st_obj = db.query(StudentDB).filter_by(phone=user["phone"]).first()
        st_grade = (st_obj.grade if st_obj else "12") or "12"
        items = db.query(QuizDB).filter_by(is_published=True, grade=st_grade).all()

    result = []
    for item in items:
        sub_obj = subs.get(item.subject_id)
        if user["role"] == "student" and sub_obj and not sub_obj.is_active:
            continue
        result.append({
            "id": item.id,
            "title": item.title,
            "price": item.price,
            "duration_minutes": item.duration_minutes,
            "grade": item.grade or "12",
            "subject_id": item.subject_id,
            "subject_name": sub_obj.name if sub_obj else "الكيمياء",
            "unit_name": item.unit_name or "عام",
            "quiz_type": item.quiz_type or "exam",
            "is_published": item.is_published,
            "pass_mark": item.pass_mark or 50,
            "shuffle_questions": bool(item.shuffle_questions),
            "due_date": item.due_date or 0,
        })
    return result

@app.get("/quiz_questions/{quiz_id}")
def get_quiz_questions_common(quiz_id: int, user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    q = db.query(QuizDB).filter_by(id=quiz_id).first()
    if not q: raise HTTPException(status_code=404)
    if user["role"] == "student":
        if not q.is_published: raise HTTPException(status_code=403)
        st_obj = db.query(StudentDB).filter_by(phone=user["phone"]).first()
        st_grade = (st_obj.grade if st_obj else "12") or "12"
        if (q.grade or "12") != st_grade:
            raise HTTPException(status_code=403, detail="غير مصرح")

    qs = db.query(QuizQuestionDB).filter_by(quiz_id=quiz_id).all()
    if user["role"] == "admin": return qs
    q_list = [
        {
            "id": item.id,
            "question_type": item.question_type or "mcq",
            "question_text": item.question_text,
            "image_path": item.image_path,
            "option_1": item.option_1,
            "option_2": item.option_2,
            "option_3": item.option_3,
            "option_4": item.option_4,
            "marks": item.marks or 1,
        }
        for item in qs
    ]
    if q.shuffle_questions:
        rng = random.Random(f"{user['phone']}:{quiz_id}")
        rng.shuffle(q_list)
    return q_list

@app.get("/grades/")
def get_my_grades(user: dict = Depends(get_current_student), db: Session = Depends(get_db)):
    return db.query(GradeDB).filter_by(student_phone=user["phone"]).all()

@app.get("/admin/grades/")
def get_all_grades_admin(grade: Optional[str] = Query(None), admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    g = normalize_grade(grade, allow_all=True)
    all_grades = db.query(GradeDB).order_by(GradeDB.id.desc()).all()
    quizzes = {qz.id: (qz.grade or "12") for qz in db.query(QuizDB).all()}
    students = {st.phone: (st.grade or "12") for st in db.query(StudentDB).all()}
    result = []
    for item in all_grades:
        item_grade = quizzes.get(item.quiz_id) or students.get(item.student_phone) or "12"
        if g and item_grade != g:
            continue
        result.append({
            "id": item.id,
            "student_name": item.student_name,
            "student_phone": item.student_phone,
            "quiz_id": item.quiz_id,
            "quiz_title": item.quiz_title,
            "score": item.score,
            "details": item.details,
            "needs_grading": bool(item.needs_grading),
            "is_late": bool(item.is_late),
            "grade": item_grade,
        })
    return result

@app.get("/questions/")
def get_questions_common(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    grade: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    term = (search or "").strip()
    if user["role"] == "admin":
        g = normalize_grade(grade, allow_all=True)
        q = db.query(QuestionDB).filter_by(needs_teacher=True)
        if g:
            q = q.filter(QuestionDB.grade == g)
        if term:
            q = q.filter((QuestionDB.question_text.contains(term)) | (QuestionDB.student_name.contains(term)))
        return q.order_by(QuestionDB.id.desc()).offset(offset).limit(limit).all()

    st_obj = db.query(StudentDB).filter_by(phone=user["phone"]).first()
    st_grade = (st_obj.grade if st_obj else "12") or "12"
    q = db.query(QuestionDB).filter_by(grade=st_grade)
    if term:
        q = q.filter((QuestionDB.question_text.contains(term)) | (QuestionDB.answer_text.contains(term)))
    return q.order_by(QuestionDB.id.desc()).offset(offset).limit(limit).all()

class DirectChangePassReq(BaseModel):
    phone: str
    old_password: str
    new_password: str

class ForgotPassReq(BaseModel):
    phone: str

class ResolvePassResetReq(BaseModel):
    student_id: int
    new_password: str

@app.post("/auth/change_password_direct")
def change_password_direct(request: Request, data: DirectChangePassReq, db: Session = Depends(get_db)):
    phone_clean = (data.phone or "").strip()
    check_rate_limit(f"chgpw:{phone_clean}", max_attempts=5, window_sec=300)
    check_rate_limit(f"chgpw-ip:{get_client_ip(request)}", max_attempts=20, window_sec=300)
    new_pass = (data.new_password or "").strip()
    if len(new_pass) < 6:
        raise HTTPException(status_code=400, detail="كلمة السر الجديدة يجب أن تكون 6 أحرف أو أرقام على الأقل")
    student = db.query(StudentDB).filter(StudentDB.phone == phone_clean).first()
    if not student or not verify_password(data.old_password, student.custom_code_hash):
        raise HTTPException(status_code=400, detail="رقم الهاتف أو كلمة السر القديمة غير صحيحة")
    student.custom_code_hash = get_password_hash(new_pass)
    student.token_version = int(getattr(student, "token_version", 0) or 0) + 1
    db.commit()
    LOGIN_ATTEMPTS.pop(f"chgpw:{phone_clean}", None)
    return {"message": "✅ تم تغيير كلمة السر بنجاح! يمكنك تسجيل الدخول الآن."}

FORGOT_MSG = "لو الرقم مسجل عندنا هيوصل طلبك للأدمن، وهيتواصل معاك قريباً."

@app.post("/auth/forgot_password_request")
def forgot_password_request(request: Request, data: ForgotPassReq, db: Session = Depends(get_db)):
    phone_clean = (data.phone or "").strip()
    check_rate_limit(f"forgot-ip:{get_client_ip(request)}", max_attempts=10, window_sec=600)
    phone_clean = (data.phone or "").strip()
    student = db.query(StudentDB).filter(StudentDB.phone == phone_clean).first()
    if not student:
        return {"message": FORGOT_MSG}
    existing = db.query(PasswordResetRequestDB).filter_by(student_id=student.id, status="pending").first()
    if not existing:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        db.add(PasswordResetRequestDB(
            student_id=student.id,
            phone=student.phone,
            student_name=student.full_name,
            status="pending",
            created_at=now_str,
        ))
        db.commit()
        notify_admin_telegram(
            f"🔐 طلب تغيير كلمة سر (نسيان الباسورد):\nالطالب: {student.full_name}\nالهاتف: {student.phone}"
        )
    return {"message": FORGOT_MSG}

@app.get("/admin/password_reset_requests")
def get_password_reset_requests(admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    reqs = db.query(PasswordResetRequestDB).filter_by(status="pending").order_by(PasswordResetRequestDB.id.desc()).all()
    return [
        {
            "id": r.id,
            "student_id": r.student_id,
            "phone": r.phone,
            "student_name": r.student_name,
            "created_at": r.created_at,
        }
        for r in reqs
    ]

@app.post("/admin/password_reset_requests/{req_id}/resolve")
def resolve_password_reset(req_id: int, data: ResolvePassResetReq, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    new_pass = (data.new_password or "").strip()
    if len(new_pass) < 6:
        raise HTTPException(status_code=400, detail="كلمة السر الجديدة يجب أن تكون 6 أحرف على الأقل")
    student = db.query(StudentDB).filter_by(id=data.student_id).first()
    if not student:
        raise HTTPException(status_code=404, detail="حساب الطالب غير موجود")
    student.custom_code_hash = get_password_hash(new_pass)
    student.token_version = int(getattr(student, "token_version", 0) or 0) + 1
    req_obj = db.query(PasswordResetRequestDB).filter_by(id=req_id).first()
    if req_obj:
        req_obj.status = "resolved"
    create_student_notification(
        db,
        student.phone,
        "🔐 تم تحديث كلمة السر",
        "قام أستاذ عبد الرحمن زويل بتعيين كلمة سر جديدة لحسابك بنجاح.",
        "info",
    )
    log_audit(db, "resolve_password_reset", student.phone, f"Resolved password reset request #{req_id}")
    db.commit()
    return {"message": f"✅ تم تعيين كلمة السر الجديدة للطالب ({student.full_name}) وإغلاق الطلب!"}

@app.delete("/admin/password_reset_requests/{req_id}")
def delete_password_reset(req_id: int, admin: dict = Depends(get_current_admin), db: Session = Depends(get_db)):
    req_obj = db.query(PasswordResetRequestDB).filter_by(id=req_id).first()
    if req_obj:
        db.delete(req_obj)
        db.commit()
    return {"message": "تم حذف الطلب"}

from fastapi.responses import HTMLResponse

_HTML_PAGE_CACHE: dict[str, tuple[float, str]] = {}

def _serve_cached_html(candidates: tuple[str, ...], not_found_msg: str) -> HTMLResponse:
    for name in candidates:
        p = os.path.join(BASE_DIR, name)
        if os.path.exists(p):
            mtime = os.path.getmtime(p)
            cached = _HTML_PAGE_CACHE.get(p)
            if not cached or cached[0] != mtime:
                with open(p, "r", encoding="utf-8") as f:
                    _HTML_PAGE_CACHE[p] = (mtime, f.read())
            return HTMLResponse(
                content=_HTML_PAGE_CACHE[p][1],
                headers={"Cache-Control": "public, max-age=60"},
            )
    raise HTTPException(status_code=404, detail=not_found_msg)

@app.get("/")
async def read_root():
    return _serve_cached_html(("index_3.html", "index_2.html", "index.html"), "Index page not found")

@app.get("/admin-jamal-super-secret-2026")
async def read_admin():
    return _serve_cached_html(("admin_4.html", "admin.html"), "Admin page not found")
@app.get("/auth/admin-portal-redirect")
def get_admin_portal_redirect(admin: dict = Depends(get_current_admin)):
    return {"redirect_url": "/admin-jamal-super-secret-2026"}

@app.get("/student")
async def read_student_dashboard():
    return _serve_cached_html(("student_3.html", "student_2.html", "student.html"), "Student page not found")