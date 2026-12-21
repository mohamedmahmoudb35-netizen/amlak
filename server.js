'use strict';
/*
 * خادم برنامج إدارة العقارات.
 * قواعد مالية أساسية (موثّقة هنا لأنها قرارات تصميم):
 * - كل المبالغ تُحسب بالهللات (أعداد صحيحة) ولا تُقبل أكثر من منزلتين عشريتين.
 * - إجمالي إيجار العقد = الإيجار السنوي × مدة العقد بالأشهر / 12، والمدة بالأشهر
 *   كسرية عند الحاجة (أشهر كاملة + أيام متبقية/أيام الشهر التالي)، والأقساط
 *   تُوزَّع بالتقريب التراكمي بحيث مجموعها = الإجمالي تمامًا بلا فرق هللة.
 * - تعديل عقد عليه مدفوعات: تُمنع تغييرات (المبلغ/التواريخ/الدورة/المستأجر/الوحدة)
 *   حتى لا تنكسر الأقساط والسندات الصادرة؛ بدون مدفوعات يُعاد توليد الأقساط
 *   داخل transaction واحدة.
 * - السداد داخل transaction مع قفل القسط FOR UPDATE، ورقم السند من عدّاد داخل
 *   نفس الـtransaction فلا فجوات عند فشل العملية. يدعم client_key اختياريًا
 *   لمنع تكرار السداد عند إعادة الإرسال (idempotency).
 */
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
// الوضع الآمن هو الافتراضي: أي قيمة لـ NODE_ENV غير 'development' و'test' تُعامَل كإنتاج،
// فلا يعتمد الأمان على أن يتذكر أحدهم ضبط NODE_ENV=production.
const IS_DEV = ['development', 'test'].includes(process.env.NODE_ENV);
const IS_PROD = !IS_DEV;
// قيم معروفة/نصوص قوالب لا تُقبل كسر أو كلمة سر في الإنتاج
const WEAK_VALUES = new Set(['change-this-secret', 'change-me-in-production', 'changeme', 'secret',
  'admin', 'admin123', 'password', 'amlak', 'amlak_secret']);
const isPlaceholder = v => WEAK_VALUES.has(String(v).trim().toLowerCase()) || /غيّر|غير-|change/i.test(String(v));
const SESSION_SECRET = process.env.SESSION_SECRET || '';
if (IS_PROD && (SESSION_SECRET.length < 32 || isPlaceholder(SESSION_SECRET))) {
  console.error('خطأ أمني: يجب ضبط SESSION_SECRET بقيمة عشوائية طويلة (32 حرفًا على الأقل) وغير افتراضية. ' +
    'ولّد واحدة بالأمر: openssl rand -hex 32');
  process.exit(1);
}
// في التطوير/الاختبار فقط: إن لم يُضبط السر نولّد سرًا عشوائيًا لكل تشغيل بدل قيمة ثابتة معروفة
const SECRET = SESSION_SECRET || crypto.randomBytes(32).toString('hex');
if (IS_DEV && !SESSION_SECRET)
  console.warn('تحذير: SESSION_SECRET غير مضبوط — استُخدم سر عشوائي مؤقت (الجلسات تنتهي عند إعادة التشغيل).');
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);
app.disable('x-powered-by');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL || 'postgres://amlak:amlak@localhost:5432/amlak',
  max: 10, connectionTimeoutMillis: 5000, idleTimeoutMillis: 30000,
});
pool.on('error', e => console.error('pool error', e.message));
const q = (text, params) => pool.query(text, params);
async function withTx(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch {}
    throw e;
  } finally { client.release(); }
}

// ---------- errors ----------
class HttpError extends Error {
  constructor(status, message, field) { super(message); this.status = status; this.field = field; }
}
const bad = (message, field) => new HttpError(400, message, field);
function pgErrorToHttp(e) {
  if (e instanceof HttpError) return e;
  switch (e && e.code) {
    case '23505': return new HttpError(409, 'قيمة مكررة موجودة مسبقًا');
    case '23503': return bad('سجل مرتبط غير موجود أو لا يمكن حذفه لوجود ارتباطات');
    case '23502': return bad('حقل مطلوب ناقص');
    case '23514': return bad('قيمة غير مسموحة');
    case '22P02': case '22007': case '22008': return bad('صيغة قيمة غير صحيحة');
    case '22003': return bad('قيمة رقمية أكبر من المسموح');
    case 'ECONNREFUSED': case 'ENOTFOUND': case 'ETIMEDOUT': case '57P03':
      return new HttpError(503, 'قاعدة البيانات غير متاحة حاليًا، حاول لاحقًا');
    default: return null;
  }
}
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// ---------- security headers & body limits ----------
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'");
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});
const jsonSmall = express.json({ limit: '512kb' });
const jsonAttach = express.json({ limit: '18mb' });   // مرفق حتى 12MB بعد فك base64
const jsonImport = express.json({ limit: '6mb' });
const jsonRestore = express.json({ limit: '50mb' });
app.use((req, res, next) => {
  if (req.path === '/api/restore') return jsonRestore(req, res, next);
  if (req.path === '/api/attachments' || req.path === '/api/payments') return jsonAttach(req, res, next);
  if (req.path.startsWith('/api/import/')) return jsonImport(req, res, next);
  return jsonSmall(req, res, next);
});
app.use(express.static(path.join(__dirname, 'public')));

// ---------- helpers: money (halalas), dates ----------
function moneyToHalalas(value, field, label) {
  if (typeof value === 'boolean' || value === null || value === undefined || typeof value === 'object')
    throw bad(`${label}: مبلغ غير صحيح`, field);
  const s = String(value).trim();
  if (!/^-?\d+(\.\d{1,2})?$/.test(s))
    throw bad(`${label}: أدخل مبلغًا صحيحًا بمنزلتين عشريتين كحد أقصى`, field);
  const neg = s.startsWith('-');
  const [int, frac = ''] = s.replace('-', '').split('.');
  const halalas = Number(int) * 100 + Number((frac + '00').slice(0, 2));
  if (!Number.isSafeInteger(halalas)) throw bad(`${label}: مبلغ أكبر من المسموح`, field);
  return neg ? -halalas : halalas;
}
const halalasToMoney = h => h / 100;
const fmtMoney = h => (h / 100).toFixed(2);

function parseDateStrict(value, field, label) {
  let s;
  if (value instanceof Date) {
    if (isNaN(value)) throw bad(`${label}: تاريخ غير صحيح`, field);
    s = `${value.getFullYear()}-${String(value.getMonth() + 1).padStart(2, '0')}-${String(value.getDate()).padStart(2, '0')}`;
  } else if (typeof value === 'string') s = value.trim();
  else throw bad(`${label}: تاريخ غير صحيح`, field);
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) throw bad(`${label}: أدخل التاريخ بصيغة YYYY-MM-DD`, field);
  const y = +m[1], mo = +m[2], d = +m[3];
  if (y < 1900 || y > 2200 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo))
    throw bad(`${label}: تاريخ غير موجود في التقويم`, field);
  return { y, m: mo, d, str: s };
}
const daysInMonth = (y, m) => new Date(Date.UTC(y, m, 0)).getUTCDate();
const dayNum = dt => Date.UTC(dt.y, dt.m - 1, dt.d) / 86400000;
const dateStr = dt => `${dt.y}-${String(dt.m).padStart(2, '0')}-${String(dt.d).padStart(2, '0')}`;
function addMonths(dt, n) {
  const total = (dt.y * 12 + (dt.m - 1)) + n;
  const y = Math.floor(total / 12), m = (total % 12) + 1;
  return { y, m, d: Math.min(dt.d, daysInMonth(y, m)) }; // 31 يناير -> 28/29 فبراير -> 31 مارس
}
function todayStr() {
  const t = new Date();
  return dateStr({ y: t.getFullYear(), m: t.getMonth() + 1, d: t.getDate() });
}
function rowDateStr(v) { // قيمة DATE من pg (Date أو نص) -> YYYY-MM-DD
  if (!v) return null;
  if (v instanceof Date) return dateStr({ y: v.getFullYear(), m: v.getMonth() + 1, d: v.getDate() });
  return String(v).slice(0, 10);
}
function parseId(value, field, label) {
  const s = String(value ?? '').trim();
  if (!/^\d+$/.test(s) || Number(s) <= 0 || Number(s) > 2147483647)
    throw bad(`${label || 'المعرّف'} غير صحيح`, field);
  return Number(s);
}

// ---------- password & session ----------
const SECTIONS = ['dashboard','properties','tenants','lands','finance','maintenance','reports','settings'];
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
}
function safeEqualBuf(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
function verifyPassword(pw, stored) {
  const [salt, hash] = String(stored || '').split(':');
  if (!salt || !hash || !/^[0-9a-f]+$/i.test(hash)) return false;
  const test = crypto.scryptSync(String(pw ?? ''), salt, 64);
  return safeEqualBuf(test, Buffer.from(hash, 'hex'));
}
const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));
function signSession(userId) {
  const payload = Buffer.from(JSON.stringify({ uid: userId, exp: Date.now() + 7*24*3600*1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}
function readSession(req) {
  const cookie = (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith('session='));
  if (!cookie) return null;
  const raw = cookie.slice(8);
  const dot = raw.lastIndexOf('.');
  if (dot <= 0) return null;
  const payload = raw.slice(0, dot), sig = raw.slice(dot + 1);
  const expect = crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
  if (!safeEqualBuf(Buffer.from(sig), Buffer.from(expect))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    return (Number.isInteger(data.uid) && data.exp > Date.now()) ? data.uid : null;
  } catch { return null; }
}
function sessionCookie(req, value, maxAge) {
  // علامة Secure حسب الاتصال الفعلي (لا حسب البيئة) كي لا يتعطل الدخول عبر HTTP العادي داخل الشبكة
  const secure = req.secure || req.headers['x-forwarded-proto'] === 'https';
  return `session=${value}; HttpOnly; Path=/; Max-Age=${maxAge}; SameSite=Lax${secure ? '; Secure' : ''}`;
}
async function audit(exec, userId, action, entity, entityId, reason) {
  try {
    await exec.query('INSERT INTO audit_log(user_id,action,entity,entity_id,reason) VALUES($1,$2,$3,$4,$5)',
      [userId || null, action, entity, entityId || null,
       reason ? String(reason).slice(0, 500) : null]);
  } catch (e) { if (exec === pool) console.error('audit', e.message); else throw e; }
}
const auditPool = (u, a, e, id, r) => audit(pool, u, a, e, id, r);

const auth = wrap(async (req, res, next) => {
  const uid = readSession(req);
  if (!uid) return res.status(401).json({ error: 'غير مسجل الدخول' });
  const { rows } = await q('SELECT id,username,name,role,permissions,active FROM users WHERE id=$1', [uid]);
  if (!rows[0] || !rows[0].active) return res.status(401).json({ error: 'الحساب غير مفعّل' });
  req.user = rows[0];
  next();
});
const hasSection = (user, section) => user.role === 'admin' || !!(user.permissions && user.permissions[section]);
function requireSection(section) {
  return (req, res, next) => hasSection(req.user, section)
    ? next() : res.status(403).json({ error: 'ليس لديك صلاحية لهذا القسم' });
}
const adminOnly = (req, res, next) =>
  req.user.role === 'admin' ? next() : res.status(403).json({ error: 'للمدير فقط' });

// ---------- schema ----------
async function initDb() {
  await q(`
  CREATE TABLE IF NOT EXISTS users(
    id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL,
    name TEXT, role TEXT NOT NULL DEFAULT 'user', permissions JSONB NOT NULL DEFAULT '{}',
    active BOOLEAN NOT NULL DEFAULT true, archived BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS properties(
    id SERIAL PRIMARY KEY, name TEXT NOT NULL, type TEXT, city TEXT, district TEXT,
    deed_number TEXT, notes TEXT, archived BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS units(
    id SERIAL PRIMARY KEY, property_id INT REFERENCES properties(id), name TEXT NOT NULL,
    type TEXT, floor TEXT, rooms INT, rent NUMERIC(12,2), elec_meter TEXT, water_meter TEXT,
    status TEXT NOT NULL DEFAULT 'متاحة', notes TEXT, archived BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS lands(
    id SERIAL PRIMARY KEY, name TEXT NOT NULL, deed_number TEXT, city TEXT, district TEXT,
    area NUMERIC(14,2), price NUMERIC(14,2), status TEXT, notes TEXT,
    archived BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS tenants(
    id SERIAL PRIMARY KEY, name TEXT NOT NULL, phone TEXT, national_id TEXT, email TEXT,
    notes TEXT, archived BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS contracts(
    id SERIAL PRIMARY KEY, contract_number TEXT, tenant_id INT REFERENCES tenants(id),
    unit_id INT REFERENCES units(id), start_date DATE, end_date DATE,
    rent_amount NUMERIC(12,2) NOT NULL DEFAULT 0, payment_cycle TEXT NOT NULL DEFAULT 'شهري',
    status TEXT NOT NULL DEFAULT 'ساري', deposit NUMERIC(12,2) DEFAULT 0, notes TEXT,
    archived BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS installments(
    id SERIAL PRIMARY KEY, contract_id INT REFERENCES contracts(id) ON DELETE CASCADE,
    seq INT, due_date DATE, amount NUMERIC(12,2) NOT NULL, paid_amount NUMERIC(12,2) NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'مستحق', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS payments(
    id SERIAL PRIMARY KEY, installment_id INT REFERENCES installments(id), contract_id INT REFERENCES contracts(id),
    amount NUMERIC(12,2) NOT NULL, paid_at DATE NOT NULL DEFAULT CURRENT_DATE, method TEXT,
    receipt_number TEXT, notes TEXT, created_by INT, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS expenses(
    id SERIAL PRIMARY KEY, property_id INT REFERENCES properties(id), title TEXT NOT NULL,
    amount NUMERIC(12,2) NOT NULL, expense_date DATE NOT NULL DEFAULT CURRENT_DATE,
    category TEXT, notes TEXT, archived BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS maintenance(
    id SERIAL PRIMARY KEY, property_id INT REFERENCES properties(id), unit_id INT REFERENCES units(id),
    title TEXT NOT NULL, team TEXT, warehouse TEXT, cost NUMERIC(12,2) DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'جديد', notes TEXT, archived BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS tasks(
    id SERIAL PRIMARY KEY, title TEXT NOT NULL, notes TEXT, due_date DATE,
    status TEXT NOT NULL DEFAULT 'مفتوحة', archived BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS attachments(
    id SERIAL PRIMARY KEY, entity TEXT NOT NULL, entity_id INT NOT NULL, filename TEXT,
    mime TEXT, data TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS audit_log(
    id SERIAL PRIMARY KEY, user_id INT, action TEXT, entity TEXT, entity_id INT, reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY, value INT NOT NULL DEFAULT 0);
  ALTER TABLE payments ADD COLUMN IF NOT EXISTS client_key TEXT;
  CREATE UNIQUE INDEX IF NOT EXISTS payments_client_key_uniq ON payments(client_key) WHERE client_key IS NOT NULL;
  CREATE INDEX IF NOT EXISTS installments_contract_idx ON installments(contract_id);
  CREATE INDEX IF NOT EXISTS contracts_unit_status_idx ON contracts(unit_id, status) WHERE NOT archived;
  CREATE INDEX IF NOT EXISTS attachments_entity_idx ON attachments(entity, entity_id);
  `);
  const { rows } = await q('SELECT count(*)::int c FROM users');
  if (rows[0].c === 0) {
    const user = process.env.ADMIN_USERNAME || 'admin';
    const pass = process.env.ADMIN_PASSWORD || (IS_DEV ? 'admin123' : '');
    if (IS_PROD && (pass.length < 10 || isPlaceholder(pass))) {
      console.error('خطأ أمني: لا يمكن إنشاء حساب المدير الأول. اضبط ADMIN_PASSWORD بكلمة سر قوية ' +
        '(10 أحرف على الأقل وغير افتراضية) ثم أعد التشغيل.');
      process.exit(1);
    }
    await q('INSERT INTO users(username,pass_hash,name,role,permissions) VALUES($1,$2,$3,$4,$5)',
      [user, hashPassword(pass), 'مدير النظام', 'admin', JSON.stringify(Object.fromEntries(SECTIONS.map(s => [s, true])))]);
    console.log('تم إنشاء مستخدم المدير الافتراضي: ' + user + ' — غيّر كلمة السر فورًا بعد أول دخول');
  }
}

// ---------- entity specs & validation ----------
const T = (label, extra = {}) => ({ type: 'text', label, max: 200, ...extra });
const NOTES = { type: 'text', label: 'الملاحظات', max: 2000 };
const ENTITIES = {
  properties: { section: 'properties', fields: {
    name: T('اسم العقار', { required: true }), type: { type: 'enum', label: 'النوع', values: ['سكني','تجاري','مختلط'] },
    city: T('المدينة', { max: 100 }), district: T('الحي', { max: 100 }),
    deed_number: T('رقم الصك', { max: 100 }), notes: NOTES } },
  units: { section: 'properties', fields: {
    property_id: { type: 'fk', label: 'العقار', table: 'properties', required: true },
    name: T('اسم/رقم الوحدة', { required: true }),
    type: { type: 'enum', label: 'النوع', values: ['شقة','غرفة حارس','مكتب','محل تجاري','فيلا','أخرى'] },
    floor: T('الدور', { max: 50 }), rooms: { type: 'int', label: 'عدد الغرف', min: 0, max: 500 },
    rent: { type: 'money', label: 'الإيجار', min: 0 },
    elec_meter: T('رقم عداد الكهرباء', { max: 50 }), water_meter: T('رقم عداد المياه', { max: 50 }),
    status: { type: 'enum', label: 'الحالة', values: ['متاحة','مؤجرة','محجوزة','صيانة'], default: 'متاحة' },
    notes: NOTES } },
  lands: { section: 'lands', fields: {
    name: T('اسم الأرض', { required: true }), deed_number: T('رقم الصك', { max: 100 }),
    city: T('المدينة', { max: 100 }), district: T('الحي', { max: 100 }),
    area: { type: 'money', label: 'المساحة', minExclusive: 0, max: 9999999999 },
    price: { type: 'money', label: 'السعر', min: 0, max: 99999999999 },
    status: { type: 'enum', label: 'الحالة', values: ['متاحة','مباعة','مؤجرة','محجوزة'], default: 'متاحة' },
    notes: NOTES } },
  tenants: { section: 'tenants', fields: {
    name: T('اسم المستأجر', { required: true }),
    phone: { type: 'phone', label: 'رقم الجوال' },
    national_id: { type: 'national', label: 'رقم الهوية' },
    email: { type: 'email', label: 'البريد الإلكتروني' }, notes: NOTES } },
  contracts: { section: 'tenants', fields: {
    contract_number: T('رقم العقد', { max: 100 }),
    tenant_id: { type: 'fk', label: 'المستأجر', table: 'tenants', required: true },
    unit_id: { type: 'fk', label: 'الوحدة', table: 'units', required: true },
    start_date: { type: 'date', label: 'تاريخ البداية', required: true },
    end_date: { type: 'date', label: 'تاريخ النهاية', required: true },
    rent_amount: { type: 'money', label: 'الإيجار السنوي', minExclusive: 0, required: true },
    payment_cycle: { type: 'enum', label: 'دورة السداد', values: ['شهري','ربع سنوي','نصف سنوي','سنوي'], default: 'شهري' },
    status: { type: 'enum', label: 'الحالة', values: ['ساري','حجز','منتهي','إخلاء','ملغي'], default: 'ساري' },
    deposit: { type: 'money', label: 'التأمين', min: 0, default: 0 }, notes: NOTES } },
  expenses: { section: 'finance', fields: {
    property_id: { type: 'fk', label: 'العقار', table: 'properties' },
    title: T('البيان', { required: true }),
    amount: { type: 'money', label: 'المبلغ', minExclusive: 0, required: true },
    expense_date: { type: 'date', label: 'التاريخ', defaultToday: true },
    category: { type: 'enum', label: 'التصنيف', values: ['صيانة','كهرباء ومياه','نظافة','إداري','أخرى'] },
    notes: NOTES } },
  maintenance: { section: 'maintenance', fields: {
    property_id: { type: 'fk', label: 'العقار', table: 'properties' },
    unit_id: { type: 'fk', label: 'الوحدة', table: 'units' },
    title: T('وصف العمل', { required: true }), team: T('فريق العمل', { max: 100 }),
    warehouse: T('المستودع', { max: 100 }),
    cost: { type: 'money', label: 'التكلفة', min: 0, default: 0 },
    status: { type: 'enum', label: 'الحالة', values: ['جديد','قيد التنفيذ','منتهي','مكتمل','ملغي'], default: 'جديد' },
    notes: NOTES } },
  tasks: { section: 'maintenance', fields: {
    title: T('المهمة', { required: true }), notes: NOTES,
    due_date: { type: 'date', label: 'تاريخ الاستحقاق' },
    status: { type: 'enum', label: 'الحالة', values: ['مفتوحة','قيد التنفيذ','منتهية','ملغية'], default: 'مفتوحة' } } },
};
const LINKS = {
  properties: [['units','property_id'],['expenses','property_id'],['maintenance','property_id']],
  units: [['contracts','unit_id'],['maintenance','unit_id']],
  tenants: [['contracts','tenant_id']],
  contracts: [['payments','contract_id']], // الأقساط تُحذف مع العقد إن لم توجد مدفوعات
  lands: [], expenses: [], maintenance: [], tasks: [],
};
const ACTIVE_CONTRACT = ['ساري', 'حجز'];

function cleanField(name, spec, raw) {
  if (raw === undefined || raw === null || (typeof raw === 'string' && raw.trim() === '')) {
    if (spec.required) throw bad(`${spec.label} مطلوب`, name);
    return spec.default !== undefined ? spec.default : null;
  }
  switch (spec.type) {
    case 'text': {
      if (typeof raw === 'object' || typeof raw === 'boolean') throw bad(`${spec.label}: نص غير صحيح`, name);
      const s = String(raw).trim();
      if (s.length > spec.max) throw bad(`${spec.label}: أطول من ${spec.max} حرف`, name);
      return s;
    }
    case 'enum':
      if (!spec.values.includes(raw)) throw bad(`${spec.label}: قيمة غير مسموحة (${spec.values.join('، ')})`, name);
      return raw;
    case 'money': {
      const h = moneyToHalalas(raw, name, spec.label);
      if (spec.min !== undefined && h < spec.min * 100) throw bad(`${spec.label}: لا يقبل قيمة سالبة`, name);
      if (spec.minExclusive !== undefined && h <= spec.minExclusive * 100)
        throw bad(`${spec.label}: يجب أن يكون أكبر من صفر`, name);
      const max = spec.max || 999999999;
      if (h > max * 100) throw bad(`${spec.label}: أكبر من الحد المسموح`, name);
      return fmtMoney(h);
    }
    case 'int': {
      const s = String(raw).trim();
      if (!/^-?\d+$/.test(s)) throw bad(`${spec.label}: عدد صحيح فقط`, name);
      const n = Number(s);
      if (n < spec.min || n > spec.max) throw bad(`${spec.label}: بين ${spec.min} و${spec.max}`, name);
      return n;
    }
    case 'date': return parseDateStrict(raw, name, spec.label).str;
    case 'fk': return parseId(raw, name, spec.label);
    case 'email': {
      const s = String(raw).trim();
      if (s.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s)) throw bad('البريد الإلكتروني غير صحيح', name);
      return s;
    }
    case 'phone': {
      const s = String(raw).trim();
      const digits = s.replace(/\D/g, '');
      if (!/^\+?[0-9\s\-()]+$/.test(s) || digits.length < 7 || digits.length > 15)
        throw bad('رقم الجوال غير صحيح', name);
      return s;
    }
    case 'national': {
      const s = String(raw).trim();
      if (!/^[A-Za-z0-9-]{4,30}$/.test(s)) throw bad('رقم الهوية غير صحيح', name);
      return s;
    }
    default: throw bad('حقل غير معروف', name);
  }
}
/* يدمج المدخلات مع السجل الحالي (عند التعديل) ثم يتحقق من الكيان كاملًا.
   opts.allowMissing: حقول مطلوبة يُسمح بغيابها (استيراد الوحدات بلا عقار). */
function validateEntity(entity, input, existing, opts = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw bad('بيانات غير صحيحة');
  const cfg = ENTITIES[entity];
  const out = {};
  for (const [name, spec] of Object.entries(cfg.fields)) {
    let raw = Object.prototype.hasOwnProperty.call(input, name) ? input[name]
      : (existing ? existing[name] : undefined);
    if (raw === undefined && spec.defaultToday) raw = todayStr();
    const sp = (opts.allowMissing || []).includes(name) ? { ...spec, required: false } : spec;
    out[name] = cleanField(name, sp, raw);
  }
  if (entity === 'contracts') {
    const start = parseDateStrict(out.start_date, 'start_date', 'تاريخ البداية');
    const end = parseDateStrict(out.end_date, 'end_date', 'تاريخ النهاية');
    if (dayNum(end) <= dayNum(start)) throw bad('تاريخ النهاية يجب أن يكون بعد تاريخ البداية', 'end_date');
    const plan = planInstallments(out);
    if (plan.monthsNum > 360 * plan.monthsDen) throw bad('مدة العقد أطول من 30 سنة', 'end_date');
    if (plan.totalHalalas < plan.installments.length)
      throw bad('الإيجار صغير جدًا بالنسبة لمدة العقد ودورة السداد', 'rent_amount');
  }
  return out;
}
async function checkForeignKeys(exec, entity, data, existing) {
  for (const [name, spec] of Object.entries(ENTITIES[entity].fields)) {
    if (spec.type !== 'fk' || data[name] === null || data[name] === undefined) continue;
    const { rows } = await exec.query(`SELECT id, archived FROM ${spec.table} WHERE id=$1`, [data[name]]);
    if (!rows[0]) throw bad(`${spec.label} غير موجود`, name);
    const unchanged = existing && Number(existing[name]) === data[name];
    if (rows[0].archived && !unchanged) throw bad(`${spec.label} مؤرشف ولا يمكن اختياره`, name);
  }
  if (entity === 'maintenance' && data.property_id && data.unit_id) {
    const { rows } = await exec.query('SELECT property_id FROM units WHERE id=$1', [data.unit_id]);
    if (rows[0] && rows[0].property_id && Number(rows[0].property_id) !== data.property_id)
      throw bad('الوحدة لا تتبع العقار المختار', 'unit_id');
  }
}

// ---------- installments plan (pure, halala-exact) ----------
const CYCLES = { 'شهري': 1, 'ربع سنوي': 3, 'نصف سنوي': 6, 'سنوي': 12 };
function roundHalfUpDiv(num, den) { // BigInt
  return Number((2n * num + den) / (2n * den));
}
function planInstallments(contract) {
  const start = parseDateStrict(contract.start_date, 'start_date', 'تاريخ البداية');
  const end = parseDateStrict(contract.end_date, 'end_date', 'تاريخ النهاية');
  const step = CYCLES[contract.payment_cycle] || 1;
  let m = (end.y - start.y) * 12 + (end.m - start.m);
  while (m > 0 && dayNum(addMonths(start, m)) > dayNum(end)) m--;
  while (dayNum(addMonths(start, m + 1)) <= dayNum(end)) m++;
  const remDays = dayNum(end) - dayNum(addMonths(start, m));
  let monthsNum, monthsDen;
  if (remDays === 0) { monthsNum = m; monthsDen = 1; }
  else {
    monthsDen = dayNum(addMonths(start, m + 1)) - dayNum(addMonths(start, m));
    monthsNum = m * monthsDen + remDays;
  }
  const annualHalalas = moneyToHalalas(contract.rent_amount, 'rent_amount', 'الإيجار السنوي');
  const totalHalalas = roundHalfUpDiv(
    BigInt(annualHalalas) * BigInt(monthsNum), BigInt(12 * monthsDen));
  const count = Math.max(1, Math.ceil(monthsNum / (monthsDen * step)));
  const installments = [];
  let prevCum = 0;
  for (let i = 1; i <= count; i++) {
    const cumMonths = Math.min(i * step * monthsDen, monthsNum);
    const cum = roundHalfUpDiv(BigInt(totalHalalas) * BigInt(cumMonths), BigInt(monthsNum));
    installments.push({
      seq: i,
      due_date: dateStr(addMonths(start, (i - 1) * step)),
      amount_halalas: cum - prevCum,
      amount: fmtMoney(cum - prevCum),
    });
    prevCum = cum;
  }
  return { installments, totalHalalas, monthsNum, monthsDen };
}
async function generateInstallments(exec, contract) {
  const plan = planInstallments(contract);
  for (const inst of plan.installments)
    await exec.query('INSERT INTO installments(contract_id,seq,due_date,amount) VALUES($1,$2,$3,$4)',
      [contract.id, inst.seq, inst.due_date, inst.amount]);
  return plan.installments.length;
}
function dynamicInstallment(row) {
  const amountH = moneyToHalalas(row.amount, 'amount', 'المبلغ');
  const paidH = moneyToHalalas(row.paid_amount ?? 0, 'paid_amount', 'المسدد');
  const due = rowDateStr(row.due_date);
  const isOverdue = paidH < amountH && due && due < todayStr();
  row.remaining = halalasToMoney(Math.max(0, amountH - paidH));
  row.is_overdue = !!isOverdue;
  row.status = paidH >= amountH ? 'مسدد'
    : isOverdue ? 'متأخر'
    : paidH > 0 ? 'مسدد جزئيًا' : 'مستحق';
  return row;
}

// ---------- unit occupancy ----------
async function assertNoOverlap(exec, unitId, startDate, endDate, excludeContractId) {
  const { rows } = await exec.query(
    `SELECT id, contract_number FROM contracts
     WHERE unit_id=$1 AND NOT archived AND status = ANY($2)
       AND start_date < $4::date AND $3::date < end_date
       AND ($5::int IS NULL OR id <> $5) LIMIT 1`,
    [unitId, ACTIVE_CONTRACT, startDate, endDate, excludeContractId || null]);
  if (rows[0])
    throw bad(`الوحدة مرتبطة بعقد ${rows[0].contract_number || ('#' + rows[0].id)} متداخل زمنيًا مع هذه الفترة`, 'unit_id');
}
async function syncUnitStatus(exec, unitId) {
  if (!unitId) return;
  const { rows } = await exec.query(
    `SELECT status FROM contracts WHERE unit_id=$1 AND NOT archived AND status = ANY($2)`,
    [unitId, ACTIVE_CONTRACT]);
  const desired = rows.some(r => r.status === 'ساري') ? 'مؤجرة'
    : rows.some(r => r.status === 'حجز') ? 'محجوزة' : null;
  if (desired) await exec.query('UPDATE units SET status=$1 WHERE id=$2', [desired, unitId]);
  else await exec.query(
    "UPDATE units SET status='متاحة' WHERE id=$1 AND status IN ('مؤجرة','محجوزة')", [unitId]);
}
async function lockUnit(exec, unitId) {
  const { rows } = await exec.query('SELECT * FROM units WHERE id=$1 FOR UPDATE', [unitId]);
  if (!rows[0]) throw bad('الوحدة غير موجودة', 'unit_id');
  return rows[0];
}

// ---------- auth routes ----------
const loginAttempts = new Map(); // key -> [timestamps of failures]
function loginLimited(key, max) {
  const now = Date.now();
  const arr = (loginAttempts.get(key) || []).filter(t => now - t < 15 * 60 * 1000);
  loginAttempts.set(key, arr);
  return arr.length >= max;
}
function recordLoginFailure(key) {
  const arr = loginAttempts.get(key) || [];
  arr.push(Date.now());
  loginAttempts.set(key, arr);
  if (loginAttempts.size > 10000) loginAttempts.clear();
}
app.post('/api/login', wrap(async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password)
    return res.status(400).json({ error: 'أدخل اسم المستخدم وكلمة السر', field: 'username' });
  if (username.length > 100 || password.length > 200)
    return res.status(400).json({ error: 'بيانات دخول غير صحيحة' });
  const ipKey = 'ip:' + (req.ip || 'unknown');
  const userKey = ipKey + '|' + username.trim().toLowerCase();
  if (loginLimited(userKey, 10) || loginLimited(ipKey, 50)) {
    res.setHeader('Retry-After', '900');
    return res.status(429).json({ error: 'محاولات دخول كثيرة، انتظر 15 دقيقة وحاول مجددًا' });
  }
  const { rows } = await q('SELECT * FROM users WHERE username=$1', [username.trim()]);
  const u = rows[0];
  const okPw = verifyPassword(password, u ? u.pass_hash : DUMMY_HASH);
  if (!u || !u.active || !okPw) {
    recordLoginFailure(userKey); recordLoginFailure(ipKey);
    return res.status(401).json({ error: 'اسم المستخدم أو كلمة السر غير صحيحة' });
  }
  loginAttempts.delete(userKey);
  res.setHeader('Set-Cookie', sessionCookie(req, signSession(u.id), 7 * 24 * 3600));
  await auditPool(u.id, 'login', 'users', u.id);
  res.json({ user: { id: u.id, username: u.username, name: u.name, role: u.role, permissions: u.permissions } });
}));
app.post('/api/logout', (req, res) => {
  res.setHeader('Set-Cookie', sessionCookie(req, '', 0));
  res.json({ ok: true });
});
app.get('/api/me', auth, (req, res) => res.json({ user: req.user, sections: SECTIONS }));
app.post('/api/change-password', auth, wrap(async (req, res) => {
  const { current, next } = req.body || {};
  if (typeof current !== 'string' || typeof next !== 'string')
    return res.status(400).json({ error: 'أدخل كلمة السر الحالية والجديدة' });
  const { rows } = await q('SELECT pass_hash FROM users WHERE id=$1', [req.user.id]);
  if (!rows[0] || !verifyPassword(current, rows[0].pass_hash))
    return res.status(400).json({ error: 'كلمة السر الحالية غير صحيحة', field: 'current' });
  if (next.length < 8 || next.length > 200)
    return res.status(400).json({ error: 'كلمة السر الجديدة بين 8 و200 حرف', field: 'next' });
  if (next === current) return res.status(400).json({ error: 'كلمة السر الجديدة مطابقة للحالية', field: 'next' });
  await q('UPDATE users SET pass_hash=$1 WHERE id=$2', [hashPassword(next), req.user.id]);
  await auditPool(req.user.id, 'change-password', 'users', req.user.id);
  res.json({ ok: true });
}));

// users admin
function cleanPermissions(p) {
  if (p === undefined) return {};
  if (!p || typeof p !== 'object' || Array.isArray(p)) throw bad('الصلاحيات غير صحيحة', 'permissions');
  const out = {};
  for (const [k, v] of Object.entries(p)) {
    if (!SECTIONS.includes(k)) throw bad('قسم صلاحيات غير معروف: ' + k, 'permissions');
    if (typeof v !== 'boolean') throw bad('قيمة الصلاحية يجب أن تكون صح/خطأ', 'permissions');
    out[k] = v;
  }
  return out;
}
function cleanUsername(u) {
  if (typeof u !== 'string' || !/^[\p{L}\p{N}_.-]{3,50}$/u.test(u.trim()))
    throw bad('اسم المستخدم: 3-50 حرفًا (حروف وأرقام و _ . -)', 'username');
  return u.trim();
}
function cleanPassword(p) {
  if (typeof p !== 'string' || p.length < 8 || p.length > 200)
    throw bad('كلمة السر بين 8 و200 حرف', 'password');
  return p;
}
app.get('/api/users', auth, adminOnly, wrap(async (req, res) => {
  const { rows } = await q('SELECT id,username,name,role,permissions,active,archived,created_at FROM users ORDER BY id');
  res.json(rows);
}));
app.post('/api/users', auth, adminOnly, wrap(async (req, res) => {
  const b = req.body || {};
  const username = cleanUsername(b.username);
  const password = cleanPassword(b.password);
  const role = b.role === undefined ? 'user' : b.role;
  if (!['admin', 'user'].includes(role)) throw bad('الدور غير صحيح', 'role');
  const name = b.name === undefined || b.name === '' ? username
    : cleanField('name', T('الاسم', { max: 100 }), b.name);
  const permissions = cleanPermissions(b.permissions);
  const dup = await q('SELECT id FROM users WHERE username=$1', [username]);
  if (dup.rows[0]) throw new HttpError(409, 'اسم المستخدم مستخدم مسبقًا', 'username');
  const { rows } = await q('INSERT INTO users(username,pass_hash,name,role,permissions) VALUES($1,$2,$3,$4,$5) RETURNING id,username,name,role,permissions,active',
    [username, hashPassword(password), name, role, JSON.stringify(permissions)]);
  await auditPool(req.user.id, 'create', 'users', rows[0].id);
  res.json(rows[0]);
}));
app.put('/api/users/:id', auth, adminOnly, wrap(async (req, res) => {
  const id = parseId(req.params.id);
  const b = req.body || {};
  const out = await withTx(async client => {
    const cur = (await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE', [id])).rows[0];
    if (!cur) throw new HttpError(404, 'المستخدم غير موجود');
    const sets = [], vals = [];
    const add = (col, val) => { vals.push(val); sets.push(`${col}=$${vals.length}`); };
    if (b.name !== undefined) add('name', cleanField('name', T('الاسم', { max: 100, required: true }), b.name));
    if (b.role !== undefined) {
      if (!['admin', 'user'].includes(b.role)) throw bad('الدور غير صحيح', 'role');
      add('role', b.role);
    }
    if (b.permissions !== undefined) add('permissions', JSON.stringify(cleanPermissions(b.permissions)));
    if (b.active !== undefined) {
      if (typeof b.active !== 'boolean') throw bad('حالة التفعيل غير صحيحة', 'active');
      add('active', b.active);
    }
    if (b.password !== undefined && b.password !== '') add('pass_hash', hashPassword(cleanPassword(b.password)));
    const losingAdmin = cur.role === 'admin' && cur.active &&
      ((b.role !== undefined && b.role !== 'admin') || b.active === false);
    if (losingAdmin) {
      const others = (await client.query(
        "SELECT count(*)::int c FROM users WHERE role='admin' AND active AND id<>$1", [id])).rows[0].c;
      if (others === 0) throw bad('لا يمكن إزالة آخر مدير مفعّل في النظام', 'role');
    }
    if (id === req.user.id && b.active === false) throw bad('لا يمكنك تعطيل حسابك الحالي', 'active');
    if (!sets.length) return { ok: true };
    vals.push(id);
    await client.query(`UPDATE users SET ${sets.join(',')} WHERE id=$${vals.length}`, vals);
    await audit(client, req.user.id, 'update', 'users', id);
    return { ok: true };
  });
  res.json(out);
}));

// ---------- dashboard ----------
app.get('/api/dashboard', auth, requireSection('dashboard'), wrap(async (req, res) => {
  const month = req.query.month || todayStr().slice(0, 7);
  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw bad('الشهر بصيغة YYYY-MM', 'month');
  const propertyId = req.query.property_id ? parseId(req.query.property_id, 'property_id', 'العقار') : null;
  const collected = await q(`SELECT COALESCE(SUM(p.amount),0) v FROM payments p
    LEFT JOIN contracts c ON c.id=p.contract_id LEFT JOIN units u ON u.id=c.unit_id
    WHERE to_char(p.paid_at,'YYYY-MM')=$1 AND ($2::int IS NULL OR u.property_id=$2)`, [month, propertyId]);
  const expenses = await q(`SELECT COALESCE(SUM(amount),0) v FROM expenses
    WHERE to_char(expense_date,'YYYY-MM')=$1 AND ($2::int IS NULL OR property_id=$2) AND NOT archived`, [month, propertyId]);
  const due = await q(`SELECT COALESCE(SUM(i.amount-i.paid_amount),0) v, count(*)::int c FROM installments i
    JOIN contracts c ON c.id=i.contract_id LEFT JOIN units u ON u.id=c.unit_id
    WHERE NOT c.archived AND i.amount>i.paid_amount AND i.due_date<=CURRENT_DATE AND ($1::int IS NULL OR u.property_id=$1)`, [propertyId]);
  const overdue = await q(`SELECT COALESCE(SUM(i.amount-i.paid_amount),0) v, count(*)::int c FROM installments i
    JOIN contracts c ON c.id=i.contract_id LEFT JOIN units u ON u.id=c.unit_id
    WHERE NOT c.archived AND i.amount>i.paid_amount AND i.due_date<CURRENT_DATE AND ($1::int IS NULL OR u.property_id=$1)`, [propertyId]);
  const units = await q(`SELECT u.*, p.name property_name FROM units u LEFT JOIN properties p ON p.id=u.property_id
    WHERE NOT u.archived ${propertyId ? 'AND u.property_id=$1' : ''} ORDER BY p.name, u.name`,
    propertyId ? [propertyId] : []);
  const counts = await q(`SELECT
    (SELECT count(*)::int FROM units WHERE NOT archived) units,
    (SELECT count(*)::int FROM units WHERE NOT archived AND status='مؤجرة') rented,
    (SELECT count(*)::int FROM properties WHERE NOT archived) properties,
    (SELECT count(*)::int FROM contracts WHERE NOT archived AND status='ساري') contracts`);
  const expiring = await q(`SELECT c.*, t.name tenant_name, u.name unit_name FROM contracts c
    LEFT JOIN tenants t ON t.id=c.tenant_id LEFT JOIN units u ON u.id=c.unit_id
    WHERE NOT c.archived AND c.status='ساري' AND c.end_date BETWEEN CURRENT_DATE AND CURRENT_DATE+60 ORDER BY c.end_date`);
  const collectedH = moneyToHalalas(collected.rows[0].v, 'amount', 'المبلغ');
  const expensesH = moneyToHalalas(expenses.rows[0].v, 'amount', 'المبلغ');
  res.json({
    month, collected: halalasToMoney(collectedH), expenses: halalasToMoney(expensesH),
    net: halalasToMoney(collectedH - expensesH),
    due: { amount: halalasToMoney(moneyToHalalas(due.rows[0].v, 'amount', 'المبلغ')), count: due.rows[0].c },
    overdue: { amount: halalasToMoney(moneyToHalalas(overdue.rows[0].v, 'amount', 'المبلغ')), count: overdue.rows[0].c },
    units: units.rows, counts: counts.rows[0], expiring: expiring.rows,
  });
}));

// ---------- entity routes ----------
async function insertEntity(exec, entity, data) {
  const fields = Object.keys(ENTITIES[entity].fields);
  const { rows } = await exec.query(
    `INSERT INTO ${entity}(${fields.join(',')}) VALUES(${fields.map((_, i) => '$' + (i + 1)).join(',')}) RETURNING *`,
    fields.map(f => data[f]));
  return rows[0];
}
async function updateEntity(exec, entity, id, data) {
  const fields = Object.keys(ENTITIES[entity].fields);
  const { rows } = await exec.query(
    `UPDATE ${entity} SET ${fields.map((f, i) => f + '=$' + (i + 1)).join(',')} WHERE id=$${fields.length + 1} RETURNING *`,
    [...fields.map(f => data[f]), id]);
  return rows[0];
}
const FINANCIAL_FIELDS = ['tenant_id', 'unit_id', 'start_date', 'end_date', 'rent_amount', 'payment_cycle'];
function contractFinancialChanged(existing, data) {
  return FINANCIAL_FIELDS.some(f => {
    if (f === 'rent_amount')
      return moneyToHalalas(existing[f] ?? 0, f, 'الإيجار') !== moneyToHalalas(data[f], f, 'الإيجار');
    if (f.endsWith('_date')) return rowDateStr(existing[f]) !== data[f];
    return String(existing[f] ?? '') !== String(data[f] ?? '');
  });
}

for (const [entity, cfg] of Object.entries(ENTITIES)) {
  app.get('/api/' + entity, auth, requireSection(cfg.section), wrap(async (req, res) => {
    const archived = req.query.archived === '1';
    let sql = `SELECT * FROM ${entity} WHERE archived=$1`;
    const params = [archived];
    if (entity === 'units' && req.query.property_id) {
      params.push(parseId(req.query.property_id, 'property_id', 'العقار'));
      sql += ` AND property_id=$${params.length}`;
    }
    if (entity === 'contracts' && req.query.tenant_id) {
      params.push(parseId(req.query.tenant_id, 'tenant_id', 'المستأجر'));
      sql += ` AND tenant_id=$${params.length}`;
    }
    sql += ' ORDER BY id DESC';
    const { rows } = await q(sql, params);
    if (entity === 'units') {
      const p = await q('SELECT id,name FROM properties');
      const map = Object.fromEntries(p.rows.map(r => [r.id, r.name]));
      rows.forEach(r => r.property_name = map[r.property_id] || '');
    }
    if (entity === 'contracts' && rows.length) {
      const t = await q('SELECT id,name FROM tenants'); const u = await q('SELECT id,name FROM units');
      const tm = Object.fromEntries(t.rows.map(r => [r.id, r.name]));
      const um = Object.fromEntries(u.rows.map(r => [r.id, r.name]));
      const agg = await q(`SELECT contract_id, COALESCE(SUM(amount),0) total,
        COALESCE(SUM(paid_amount),0) paid, count(*)::int c
        FROM installments WHERE contract_id = ANY($1) GROUP BY contract_id`, [rows.map(r => r.id)]);
      const am = Object.fromEntries(agg.rows.map(r => [r.contract_id, r]));
      rows.forEach(r => {
        r.tenant_name = tm[r.tenant_id] || ''; r.unit_name = um[r.unit_id] || '';
        const a = am[r.id];
        const totalH = a ? moneyToHalalas(a.total, 'amount', 'المبلغ') : 0;
        const paidH = a ? moneyToHalalas(a.paid, 'amount', 'المبلغ') : 0;
        r.installments_total = halalasToMoney(totalH);
        r.paid_total = halalasToMoney(paidH);
        r.remaining_total = halalasToMoney(totalH - paidH);
        r.installments_count = a ? a.c : 0;
      });
    }
    res.json(rows);
  }));

  app.post('/api/' + entity, auth, requireSection(cfg.section), wrap(async (req, res) => {
    const data = validateEntity(entity, req.body || {});
    const row = await withTx(async client => {
      if (entity === 'contracts') await lockUnit(client, data.unit_id);
      await checkForeignKeys(client, entity, data);
      if (entity === 'contracts' && ACTIVE_CONTRACT.includes(data.status))
        await assertNoOverlap(client, data.unit_id, data.start_date, data.end_date, null);
      const inserted = await insertEntity(client, entity, data);
      if (entity === 'contracts') {
        inserted.installments_created = ACTIVE_CONTRACT.includes(data.status)
          ? await generateInstallments(client, inserted) : 0;
        inserted.installments_total = halalasToMoney(planInstallments(data).totalHalalas);
        if (ACTIVE_CONTRACT.includes(data.status)) await syncUnitStatus(client, data.unit_id);
      }
      await audit(client, req.user.id, 'create', entity, inserted.id);
      return inserted;
    });
    res.json(row);
  }));

  app.put('/api/' + entity + '/:id', auth, requireSection(cfg.section), wrap(async (req, res) => {
    const id = parseId(req.params.id);
    const row = await withTx(async client => {
      const existing = (await client.query(`SELECT * FROM ${entity} WHERE id=$1 FOR UPDATE`, [id])).rows[0];
      if (!existing) throw new HttpError(404, 'السجل غير موجود');
      const data = validateEntity(entity, req.body || {}, existing);
      if (entity === 'contracts') {
        // قفل الوحدتين (القديمة والجديدة) بترتيب ثابت لمنع الجمود
        const unitIds = [...new Set([existing.unit_id, data.unit_id].filter(Boolean))].sort((a, b) => a - b);
        for (const uid of unitIds) await lockUnit(client, uid);
      }
      await checkForeignKeys(client, entity, data, existing);
      if (entity === 'units' && data.status !== existing.status) {
        const active = (await client.query(
          `SELECT status FROM contracts WHERE unit_id=$1 AND NOT archived AND status = ANY($2)`,
          [id, ACTIVE_CONTRACT])).rows;
        const expected = active.some(r => r.status === 'ساري') ? 'مؤجرة'
          : active.some(r => r.status === 'حجز') ? 'محجوزة' : null;
        if (expected && data.status !== expected)
          throw bad(`لا يمكن تغيير حالة الوحدة يدويًا وهي مرتبطة بعقد ${expected === 'مؤجرة' ? 'سارٍ' : 'حجز'}`, 'status');
      }
      let installmentsCreated;
      if (entity === 'contracts') {
        const financialChanged = contractFinancialChanged(existing, data);
        const pay = (await client.query(
          'SELECT count(*)::int c FROM payments WHERE contract_id=$1', [id])).rows[0].c;
        if (financialChanged && pay > 0)
          throw bad('لا يمكن تعديل مبلغ/تواريخ/دورة/مستأجر/وحدة عقد عليه مدفوعات مسجلة', 'rent_amount');
        if (!existing.archived && ACTIVE_CONTRACT.includes(data.status))
          await assertNoOverlap(client, data.unit_id, data.start_date, data.end_date, id);
        const updated = await updateEntity(client, entity, id, data);
        const instCount = (await client.query(
          'SELECT count(*)::int c FROM installments WHERE contract_id=$1', [id])).rows[0].c;
        if (financialChanged && pay === 0 && (instCount > 0 || ACTIVE_CONTRACT.includes(data.status))) {
          await client.query('DELETE FROM installments WHERE contract_id=$1', [id]);
          installmentsCreated = await generateInstallments(client, updated);
        } else if (!existing.archived && ACTIVE_CONTRACT.includes(data.status) && instCount === 0) {
          installmentsCreated = await generateInstallments(client, updated);
        }
        if (!existing.archived && (ACTIVE_CONTRACT.includes(existing.status) ||
            ACTIVE_CONTRACT.includes(data.status) || data.unit_id !== existing.unit_id)) {
          await syncUnitStatus(client, existing.unit_id);
          if (data.unit_id !== existing.unit_id) await syncUnitStatus(client, data.unit_id);
        }
        if (installmentsCreated !== undefined) updated.installments_created = installmentsCreated;
        await audit(client, req.user.id, 'update', entity, id);
        return updated;
      }
      const updated = await updateEntity(client, entity, id, data);
      await audit(client, req.user.id, 'update', entity, id);
      return updated;
    });
    res.json(row);
  }));

  app.post('/api/' + entity + '/:id/archive', auth, requireSection(cfg.section), wrap(async (req, res) => {
    const id = parseId(req.params.id);
    await withTx(async client => {
      const existing = (await client.query(`SELECT * FROM ${entity} WHERE id=$1 FOR UPDATE`, [id])).rows[0];
      if (!existing) throw new HttpError(404, 'السجل غير موجود');
      if (entity === 'units') {
        const active = (await client.query(
          `SELECT count(*)::int c FROM contracts WHERE unit_id=$1 AND NOT archived AND status = ANY($2)`,
          [id, ACTIVE_CONTRACT])).rows[0].c;
        if (active > 0) throw bad('لا يمكن أرشفة وحدة عليها عقد سارٍ أو حجز');
      }
      await client.query(`UPDATE ${entity} SET archived=true WHERE id=$1`, [id]);
      if (entity === 'contracts' && ACTIVE_CONTRACT.includes(existing.status))
        await syncUnitStatus(client, existing.unit_id);
      await audit(client, req.user.id, 'archive', entity, id, req.body && req.body.reason);
    });
    res.json({ ok: true });
  }));

  app.post('/api/' + entity + '/:id/restore', auth, requireSection(cfg.section), wrap(async (req, res) => {
    const id = parseId(req.params.id);
    await withTx(async client => {
      const existing = (await client.query(`SELECT * FROM ${entity} WHERE id=$1 FOR UPDATE`, [id])).rows[0];
      if (!existing) throw new HttpError(404, 'السجل غير موجود');
      if (entity === 'contracts' && ACTIVE_CONTRACT.includes(existing.status) && existing.unit_id) {
        await lockUnit(client, existing.unit_id);
        await assertNoOverlap(client, existing.unit_id,
          rowDateStr(existing.start_date), rowDateStr(existing.end_date), id);
      }
      await client.query(`UPDATE ${entity} SET archived=false WHERE id=$1`, [id]);
      if (entity === 'contracts') {
        const instCount = (await client.query(
          'SELECT count(*)::int c FROM installments WHERE contract_id=$1', [id])).rows[0].c;
        if (ACTIVE_CONTRACT.includes(existing.status) && instCount === 0)
          await generateInstallments(client, existing);
        await syncUnitStatus(client, existing.unit_id);
      }
      await audit(client, req.user.id, 'restore', entity, id, req.body && req.body.reason);
    });
    res.json({ ok: true });
  }));

  app.delete('/api/' + entity + '/:id', auth, requireSection(cfg.section), wrap(async (req, res) => {
    const id = parseId(req.params.id);
    await withTx(async client => {
      const existing = (await client.query(`SELECT * FROM ${entity} WHERE id=$1 FOR UPDATE`, [id])).rows[0];
      if (!existing) throw new HttpError(404, 'السجل غير موجود');
      for (const [tbl, col] of (LINKS[entity] || [])) {
        const { rows } = await client.query(`SELECT count(*)::int c FROM ${tbl} WHERE ${col}=$1`, [id]);
        if (rows[0].c > 0) throw bad('لا يمكن الحذف لوجود سجلات مرتبطة، استخدم الأرشفة');
      }
      await client.query('DELETE FROM attachments WHERE entity=$1 AND entity_id=$2', [entity, id]);
      await client.query(`DELETE FROM ${entity} WHERE id=$1`, [id]); // أقساط العقد CASCADE
      if (entity === 'contracts' && !existing.archived && ACTIVE_CONTRACT.includes(existing.status))
        await syncUnitStatus(client, existing.unit_id);
      await audit(client, req.user.id, 'delete', entity, id, req.body && req.body.reason);
    });
    res.json({ ok: true });
  }));
}

// ---------- attachments validation (shared) ----------
const ATTACH_ENTITIES = {
  properties: ['properties', 'properties'], units: ['properties', 'units'],
  tenants: ['tenants', 'tenants'], contracts: ['tenants', 'contracts'],
  lands: ['lands', 'lands'], expenses: ['finance', 'expenses'],
  payments: ['finance', 'payments'], installments: ['finance', 'installments'],
  maintenance: ['maintenance', 'maintenance'], tasks: ['maintenance', 'tasks'],
};
const ALLOWED_MIME = new Set([
  'image/png', 'image/jpeg', 'image/gif', 'image/webp', 'application/pdf',
  'text/plain', 'text/csv',
  'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.ms-excel', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
]);
const MAX_ATTACH_BYTES = 12 * 1024 * 1024;
function validateAttachment(att) {
  if (!att || typeof att !== 'object') throw bad('المرفق غير صحيح', 'attachment');
  const data = att.data;
  if (typeof data !== 'string' || !data) throw bad('بيانات المرفق ناقصة', 'attachment');
  const m = /^data:([^;,]+);base64,([A-Za-z0-9+/=\s]+)$/.exec(data);
  if (!m) throw bad('المرفق يجب أن يكون بصيغة data URL (base64)', 'attachment');
  const mime = (att.mime || m[1] || '').toLowerCase();
  if (!ALLOWED_MIME.has(mime) || !ALLOWED_MIME.has(m[1].toLowerCase()))
    throw bad('نوع الملف غير مسموح (صور، PDF، مستندات مكتبية، نصوص فقط)', 'attachment');
  const b64 = m[2].replace(/\s/g, '');
  if (b64.length % 4 !== 0) throw bad('بيانات المرفق تالفة', 'attachment');
  const approxBytes = Math.floor(b64.length * 3 / 4);
  if (approxBytes > MAX_ATTACH_BYTES) throw bad('حجم المرفق أكبر من 12 ميجابايت', 'attachment');
  const filename = String(att.filename || 'مرفق').replace(/[\\/]/g, '_').slice(0, 255) || 'مرفق';
  return { filename, mime, data };
}
async function assertAttachAccess(exec, user, entity, entityId) {
  const info = ATTACH_ENTITIES[entity];
  if (!info) throw bad('نوع كيان المرفق غير معروف', 'entity');
  if (!hasSection(user, info[0]))
    throw new HttpError(403, 'ليس لديك صلاحية لهذا القسم');
  const { rows } = await exec.query(`SELECT id FROM ${info[1]} WHERE id=$1`, [entityId]);
  if (!rows[0]) throw new HttpError(404, 'السجل المرتبط بالمرفق غير موجود');
}

// ---------- installments & payments ----------
app.get('/api/installments', auth, requireSection('finance'), wrap(async (req, res) => {
  const params = []; let where = 'WHERE 1=1';
  if (req.query.contract_id) {
    params.push(parseId(req.query.contract_id, 'contract_id', 'العقد'));
    where += ` AND i.contract_id=$${params.length}`;
  }
  const status = req.query.status;
  if (status !== undefined && !['overdue', 'due', 'paid', 'partial', 'unpaid'].includes(status))
    throw bad('حالة قسط غير معروفة', 'status');
  if (status === 'overdue') where += ` AND i.amount>i.paid_amount AND i.due_date<CURRENT_DATE`;
  if (status === 'due') where += ` AND i.amount>i.paid_amount AND i.due_date<=CURRENT_DATE`;
  if (status === 'paid') where += ` AND i.paid_amount>=i.amount`;
  if (status === 'partial') where += ` AND i.paid_amount>0 AND i.paid_amount<i.amount`;
  if (status === 'unpaid') where += ` AND i.paid_amount<i.amount`;
  const { rows } = await q(`SELECT i.*, t.name tenant_name, u.name unit_name, c.contract_number
    FROM installments i JOIN contracts c ON c.id=i.contract_id
    LEFT JOIN tenants t ON t.id=c.tenant_id LEFT JOIN units u ON u.id=c.unit_id
    ${where} ORDER BY i.due_date, i.id`, params);
  res.json(rows.map(dynamicInstallment));
}));
app.get('/api/payments', auth, requireSection('finance'), wrap(async (req, res) => {
  const params = []; let where = 'WHERE 1=1';
  if (req.query.contract_id) {
    params.push(parseId(req.query.contract_id, 'contract_id', 'العقد'));
    where += ` AND p.contract_id=$${params.length}`;
  }
  const { rows } = await q(`SELECT p.*, t.name tenant_name, u.name unit_name FROM payments p
    LEFT JOIN contracts c ON c.id=p.contract_id LEFT JOIN tenants t ON t.id=c.tenant_id
    LEFT JOIN units u ON u.id=c.unit_id ${where} ORDER BY p.id DESC LIMIT 500`, params);
  res.json(rows);
}));
const PAY_METHODS = ['تحويل بنكي', 'نقدًا', 'نقدا', 'شبكة', 'شيك', 'أخرى'];
app.post('/api/payments', auth, requireSection('finance'), wrap(async (req, res) => {
  const b = req.body || {};
  const installmentId = parseId(b.installment_id, 'installment_id', 'القسط');
  const amountH = moneyToHalalas(b.amount, 'amount', 'مبلغ السداد');
  if (amountH <= 0) throw bad('مبلغ السداد يجب أن يكون أكبر من صفر', 'amount');
  if (amountH > 99999999900) throw bad('مبلغ السداد أكبر من الحد المسموح', 'amount');
  const paidAt = b.paid_at ? parseDateStrict(b.paid_at, 'paid_at', 'تاريخ السداد').str : todayStr();
  if (paidAt > todayStr()) throw bad('تاريخ السداد لا يمكن أن يكون في المستقبل', 'paid_at');
  let method = null;
  if (b.method !== undefined && b.method !== null && b.method !== '') {
    if (!PAY_METHODS.includes(b.method)) throw bad('طريقة دفع غير مسموحة', 'method');
    method = b.method;
  }
  const notes = b.notes ? cleanField('notes', NOTES, b.notes) : null;
  let clientKey = null;
  if (b.client_key !== undefined && b.client_key !== null && b.client_key !== '') {
    if (typeof b.client_key !== 'string' || !/^[A-Za-z0-9_-]{8,100}$/.test(b.client_key))
      throw bad('client_key غير صحيح', 'client_key');
    clientKey = b.client_key;
  }
  const attachment = b.attachment ? validateAttachment(b.attachment) : null;

  const result = await withTx(async client => {
    const inst = (await client.query(
      'SELECT * FROM installments WHERE id=$1 FOR UPDATE', [installmentId])).rows[0];
    if (!inst) throw new HttpError(404, 'القسط غير موجود');
    if (clientKey) {
      const prev = (await client.query('SELECT * FROM payments WHERE client_key=$1', [clientKey])).rows[0];
      if (prev) {
        if (prev.installment_id !== installmentId ||
            moneyToHalalas(prev.amount, 'amount', 'المبلغ') !== amountH)
          throw new HttpError(409, 'client_key مستخدم مسبقًا لسداد مختلف', 'client_key');
        return buildPaymentResponse(client, prev, inst, true);
      }
    }
    const contractRow = (await client.query(
      'SELECT archived FROM contracts WHERE id=$1', [inst.contract_id])).rows[0];
    if (!contractRow) throw new HttpError(404, 'العقد غير موجود');
    if (contractRow.archived) throw bad('العقد مؤرشف ولا يقبل سدادًا');
    const amountInstH = moneyToHalalas(inst.amount, 'amount', 'المبلغ');
    const paidH = moneyToHalalas(inst.paid_amount ?? 0, 'paid_amount', 'المسدد');
    const remainingH = amountInstH - paidH;
    if (remainingH <= 0) throw bad('القسط مسدد بالكامل', 'amount');
    if (amountH > remainingH)
      throw bad(`المبلغ يتجاوز المتبقي على القسط (${fmtMoney(remainingH)} ر.س)`, 'amount');
    // العدّاد داخل نفس الـtransaction: أي فشل لاحق يتراجع فلا فجوات في أرقام السندات
    const counter = (await client.query(`INSERT INTO counters(name,value) VALUES('receipt',1)
      ON CONFLICT(name) DO UPDATE SET value=counters.value+1 RETURNING value`)).rows[0].value;
    const receipt = 'سند-' + String(counter).padStart(4, '0');
    const payment = (await client.query(
      `INSERT INTO payments(installment_id,contract_id,amount,paid_at,method,receipt_number,notes,created_by,client_key)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [installmentId, inst.contract_id, fmtMoney(amountH), paidAt, method, receipt, notes, req.user.id, clientKey])).rows[0];
    const newPaidH = paidH + amountH;
    const storedStatus = newPaidH >= amountInstH ? 'مسدد' : 'مسدد جزئيًا';
    const updatedInst = (await client.query(
      'UPDATE installments SET paid_amount=$1,status=$2 WHERE id=$3 RETURNING *',
      [fmtMoney(newPaidH), storedStatus, installmentId])).rows[0];
    if (attachment)
      await client.query('INSERT INTO attachments(entity,entity_id,filename,mime,data) VALUES($1,$2,$3,$4,$5)',
        ['payments', payment.id, attachment.filename, attachment.mime, attachment.data]);
    await audit(client, req.user.id, 'payment', 'payments', payment.id);
    return buildPaymentResponse(client, payment, updatedInst, false);
  });
  res.json(result);
}));
async function buildPaymentResponse(client, payment, inst, idempotent) {
  const contract = (await client.query(`SELECT c.*, t.name tenant_name, u.name unit_name FROM contracts c
    LEFT JOIN tenants t ON t.id=c.tenant_id LEFT JOIN units u ON u.id=c.unit_id WHERE c.id=$1`,
    [payment.contract_id])).rows[0];
  const freshInst = (await client.query('SELECT * FROM installments WHERE id=$1', [inst.id])).rows[0] || inst;
  const remaining = (await client.query(
    'SELECT COALESCE(SUM(amount-paid_amount),0) v FROM installments WHERE contract_id=$1',
    [payment.contract_id])).rows[0].v;
  const out = {
    payment, contract,
    installment: dynamicInstallment({ ...freshInst }),
    remaining: halalasToMoney(moneyToHalalas(remaining, 'amount', 'المبلغ')),
  };
  if (idempotent) out.idempotent = true;
  return out;
}
app.get('/api/tenants/:id/statement', auth, requireSection('tenants'), wrap(async (req, res) => {
  const id = parseId(req.params.id);
  const tenant = (await q('SELECT * FROM tenants WHERE id=$1', [id])).rows[0];
  if (!tenant) return res.status(404).json({ error: 'المستأجر غير موجود' });
  const contracts = (await q(`SELECT c.*, u.name unit_name FROM contracts c LEFT JOIN units u ON u.id=c.unit_id
    WHERE c.tenant_id=$1 ORDER BY c.id DESC`, [id])).rows;
  const installments = (await q(`SELECT i.* FROM installments i JOIN contracts c ON c.id=i.contract_id
    WHERE c.tenant_id=$1 ORDER BY i.due_date`, [id])).rows.map(dynamicInstallment);
  const payments = (await q(`SELECT p.* FROM payments p JOIN contracts c ON c.id=p.contract_id
    WHERE c.tenant_id=$1 ORDER BY p.paid_at`, [id])).rows;
  const dueH = installments.reduce((s, i) => s + moneyToHalalas(i.amount, 'amount', 'المبلغ'), 0);
  const paidH = installments.reduce((s, i) => s + moneyToHalalas(i.paid_amount ?? 0, 'amount', 'المبلغ'), 0);
  res.json({ tenant, contracts, installments, payments,
    totals: { due: halalasToMoney(dueH), paid: halalasToMoney(paidH), remaining: halalasToMoney(dueH - paidH) } });
}));

// ---------- search (permission-filtered) ----------
app.get('/api/search', auth, wrap(async (req, res) => {
  const raw = String(req.query.q || '').trim().slice(0, 100);
  const empty = { tenants: [], contracts: [], lands: [], units: [], properties: [] };
  if (!raw) return res.json(empty);
  const term = '%' + raw.replace(/[\\%_]/g, c => '\\' + c) + '%';
  const can = s => hasSection(req.user, s);
  const [tenants, contracts, lands, units, properties] = await Promise.all([
    can('tenants') ? q(`SELECT id,name,phone,national_id FROM tenants
      WHERE NOT archived AND (name ILIKE $1 OR phone ILIKE $1 OR national_id ILIKE $1) LIMIT 20`, [term]) : { rows: [] },
    can('tenants') ? q(`SELECT c.id,c.contract_number,t.name tenant_name FROM contracts c
      LEFT JOIN tenants t ON t.id=c.tenant_id
      WHERE NOT c.archived AND (c.contract_number ILIKE $1 OR t.name ILIKE $1) LIMIT 20`, [term]) : { rows: [] },
    can('lands') ? q(`SELECT id,name,deed_number FROM lands
      WHERE NOT archived AND (name ILIKE $1 OR deed_number ILIKE $1) LIMIT 20`, [term]) : { rows: [] },
    can('properties') ? q(`SELECT u.id,u.name,u.elec_meter,u.water_meter,p.name property_name FROM units u
      LEFT JOIN properties p ON p.id=u.property_id
      WHERE NOT u.archived AND (u.name ILIKE $1 OR u.elec_meter ILIKE $1 OR u.water_meter ILIKE $1) LIMIT 20`, [term]) : { rows: [] },
    can('properties') ? q(`SELECT id,name,deed_number FROM properties
      WHERE NOT archived AND (name ILIKE $1 OR deed_number ILIKE $1) LIMIT 20`, [term]) : { rows: [] },
  ]);
  res.json({ tenants: tenants.rows, contracts: contracts.rows, lands: lands.rows,
             units: units.rows, properties: properties.rows });
}));

// ---------- reports & export ----------
app.get('/api/reports', auth, requireSection('reports'), wrap(async (req, res) => {
  const from = req.query.from ? parseDateStrict(req.query.from, 'from', 'من تاريخ').str : '2000-01-01';
  const to = req.query.to ? parseDateStrict(req.query.to, 'to', 'إلى تاريخ').str : '2100-01-01';
  if (from > to) throw bad('تاريخ البداية بعد تاريخ النهاية', 'from');
  const pid = req.query.property_id ? parseId(req.query.property_id, 'property_id', 'العقار') : null;
  const payments = (await q(`SELECT p.*, t.name tenant_name, u.name unit_name, pr.name property_name FROM payments p
    LEFT JOIN contracts c ON c.id=p.contract_id LEFT JOIN tenants t ON t.id=c.tenant_id
    LEFT JOIN units u ON u.id=c.unit_id LEFT JOIN properties pr ON pr.id=u.property_id
    WHERE p.paid_at BETWEEN $1 AND $2 AND ($3::int IS NULL OR u.property_id=$3) ORDER BY p.paid_at`, [from, to, pid])).rows;
  const expenses = (await q(`SELECT e.*, pr.name property_name FROM expenses e LEFT JOIN properties pr ON pr.id=e.property_id
    WHERE e.expense_date BETWEEN $1 AND $2 AND ($3::int IS NULL OR e.property_id=$3) AND NOT e.archived ORDER BY e.expense_date`, [from, to, pid])).rows;
  const overdue = (await q(`SELECT i.*, t.name tenant_name, u.name unit_name FROM installments i
    JOIN contracts c ON c.id=i.contract_id LEFT JOIN tenants t ON t.id=c.tenant_id LEFT JOIN units u ON u.id=c.unit_id
    WHERE NOT c.archived AND i.amount>i.paid_amount AND i.due_date<CURRENT_DATE AND ($1::int IS NULL OR u.property_id=$1) ORDER BY i.due_date`, [pid])).rows
    .map(dynamicInstallment);
  const sumH = (rows, fn) => halalasToMoney(rows.reduce((s, r) => s + fn(r), 0));
  res.json({ payments, expenses, overdue,
    totals: {
      collected: sumH(payments, p => moneyToHalalas(p.amount, 'amount', 'المبلغ')),
      expenses: sumH(expenses, e => moneyToHalalas(e.amount, 'amount', 'المبلغ')),
      overdue: sumH(overdue, i => moneyToHalalas(i.amount, 'amount', 'المبلغ') - moneyToHalalas(i.paid_amount ?? 0, 'amount', 'المبلغ')),
    } });
}));
function toCsv(rows, cols) {
  const esc = v => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // منع حقن صيغ Excel
    return '"' + s.replace(/"/g, '""') + '"';
  };
  return '\uFEFF' + cols.map(c => esc(c.label)).join(',') + '\n' +
    rows.map(r => cols.map(c => esc(r[c.key])).join(',')).join('\n');
}
app.get('/api/export/:kind', auth, requireSection('reports'), wrap(async (req, res) => {
  const kind = req.params.kind;
  // كل نوع تصدير يتطلب صلاحية «التقارير» + صلاحية القسم الذي تنتمي إليه البيانات،
  // فلا يصدّر مستخدم «التقارير» فقط بيانات المستأجرين (جوال/هوية) دون صلاحية المستأجرين.
  const EXPORT_SECTION = { tenants: 'tenants', properties: 'properties', units: 'properties',
    payments: 'finance', expenses: 'finance' };
  if (EXPORT_SECTION[kind] && !hasSection(req.user, EXPORT_SECTION[kind]))
    return res.status(403).json({ error: 'ليس لديك صلاحية لتصدير هذه البيانات' });
  const map = {
    tenants: ['SELECT * FROM tenants WHERE NOT archived', [['name','الاسم'],['phone','الجوال'],['national_id','الهوية'],['email','البريد']]],
    properties: ['SELECT * FROM properties WHERE NOT archived', [['name','الاسم'],['type','النوع'],['city','المدينة'],['district','الحي'],['deed_number','رقم الصك']]],
    units: ['SELECT * FROM units WHERE NOT archived', [['name','الوحدة'],['type','النوع'],['floor','الدور'],['rooms','الغرف'],['rent','الإيجار'],['elec_meter','عداد الكهرباء'],['water_meter','عداد المياه'],['status','الحالة']]],
    payments: ['SELECT * FROM payments ORDER BY paid_at', [['receipt_number','رقم السند'],['paid_at','التاريخ'],['amount','المبلغ'],['method','طريقة الدفع']]],
    expenses: ['SELECT * FROM expenses WHERE NOT archived ORDER BY expense_date', [['title','البيان'],['expense_date','التاريخ'],['amount','المبلغ'],['category','التصنيف']]],
  };
  if (!map[kind]) return res.status(404).json({ error: 'نوع غير معروف' });
  const { rows } = await q(map[kind][0]);
  rows.forEach(r => { if (r.paid_at) r.paid_at = rowDateStr(r.paid_at); if (r.expense_date) r.expense_date = rowDateStr(r.expense_date); });
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${kind}.csv"`);
  await auditPool(req.user.id, 'export', kind, null, 'rows=' + rows.length);
  res.send(toCsv(rows, map[kind][1].map(([key, label]) => ({ key, label }))));
}));

// ---------- import CSV ----------
function parseCsv(text) {
  const src = String(text).replace(/^\uFEFF/, '');
  const rows = []; let row = [], cur = '', inQ = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQ) {
      if (ch === '"') { if (src[i + 1] === '"') { cur += '"'; i++; } else inQ = false; }
      else cur += ch;
    } else if (ch === '"') inQ = true;
    else if (ch === ',') { row.push(cur); cur = ''; }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && src[i + 1] === '\n') i++;
      row.push(cur); cur = '';
      if (row.some(c => c.trim() !== '')) rows.push(row);
      row = [];
    } else cur += ch;
  }
  row.push(cur);
  if (row.some(c => c.trim() !== '')) rows.push(row);
  if (!rows.length) return [];
  const headers = rows[0].map(h => h.trim());
  return rows.slice(1).map(cells =>
    Object.fromEntries(headers.map((h, i) => [h, (cells[i] ?? '').trim()])));
}
const IMPORT_MAP = {
  tenants: { 'الاسم':'name','الجوال':'phone','الهوية':'national_id','البريد':'email','الملاحظات':'notes',
             'name':'name','phone':'phone','national_id':'national_id','email':'email','notes':'notes' },
  properties: { 'الاسم':'name','النوع':'type','المدينة':'city','الحي':'district','رقم الصك':'deed_number','الملاحظات':'notes',
             'name':'name','type':'type','city':'city','district':'district','deed_number':'deed_number','notes':'notes' },
  units: { 'الوحدة':'name','النوع':'type','الدور':'floor','الغرف':'rooms','الإيجار':'rent','عداد الكهرباء':'elec_meter',
           'عداد المياه':'water_meter','الحالة':'status','العقار':'__property_name','رقم العقار':'property_id','الملاحظات':'notes',
           'name':'name','type':'type','floor':'floor','rooms':'rooms','rent':'rent','elec_meter':'elec_meter',
           'water_meter':'water_meter','status':'status','property_id':'property_id','notes':'notes' },
  lands: { 'الاسم':'name','رقم الصك':'deed_number','المدينة':'city','الحي':'district','المساحة':'area','السعر':'price',
           'الحالة':'status','الملاحظات':'notes',
           'name':'name','deed_number':'deed_number','city':'city','district':'district','area':'area','price':'price','status':'status','notes':'notes' },
};
app.post('/api/import/:kind', auth, adminOnly, wrap(async (req, res) => {
  const kind = req.params.kind, map = IMPORT_MAP[kind];
  if (!map || !ENTITIES[kind]) return res.status(404).json({ error: 'نوع استيراد غير معروف' });
  if (!req.body || typeof req.body.csv !== 'string' || !req.body.csv.trim())
    throw bad('أرسل محتوى CSV في حقل csv', 'csv');
  if (req.body.csv.length > 5 * 1024 * 1024) throw new HttpError(413, 'ملف الاستيراد أكبر من 5 ميجابايت', 'csv');
  const rows = parseCsv(req.body.csv);
  if (rows.length > 5000) throw bad('عدد الصفوف أكبر من 5000', 'csv');
  let inserted = 0;
  const errors = [];
  await withTx(async client => {
    for (let idx = 0; idx < rows.length; idx++) {
      const r = rows[idx];
      await client.query('SAVEPOINT import_row');
      try {
        const data = {};
        let propertyName = null;
        for (const [h, v] of Object.entries(r)) {
          if (!map[h] || v === '') continue;
          if (map[h] === '__property_name') propertyName = v;
          else data[map[h]] = v;
        }
        if (propertyName && !data.property_id) {
          const found = (await client.query(
            'SELECT id FROM properties WHERE name=$1 AND NOT archived ORDER BY id LIMIT 1', [propertyName])).rows[0];
          if (!found) throw bad(`العقار "${propertyName}" غير موجود`, 'property_id');
          data.property_id = found.id;
        }
        // استيراد الوحدات من القالب القديم بلا عمود عقار: يُسمح بغيابه هنا فقط
        const cleaned = validateEntity(kind, data, null,
          kind === 'units' ? { allowMissing: ['property_id'] } : {});
        await checkForeignKeys(client, kind, cleaned);
        await insertEntity(client, kind, cleaned);
        await client.query('RELEASE SAVEPOINT import_row');
        inserted++;
      } catch (e) {
        await client.query('ROLLBACK TO SAVEPOINT import_row');
        await client.query('RELEASE SAVEPOINT import_row');
        const http = pgErrorToHttp(e);
        errors.push({ row: idx + 2, error: http ? http.message : 'خطأ في الصف',
                      ...(http && http.field ? { field: http.field } : {}) });
      }
    }
    await audit(client, req.user.id, 'import', kind, null, inserted + ' صف، ' + errors.length + ' خطأ');
  });
  res.json({ inserted, skipped: errors.length, errors: errors.slice(0, 100), errors_total: errors.length });
}));
app.get('/api/import-template/:kind', auth, adminOnly, (req, res) => {
  const map = IMPORT_MAP[req.params.kind];
  if (!map) return res.status(404).json({ error: 'نوع غير معروف' });
  const headers = Object.keys(map).filter(h => /[؀-ۿ]/.test(h));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="template-${req.params.kind}.csv"`);
  res.send('\uFEFF' + headers.join(',') + '\n');
});

// ---------- attachments ----------
app.post('/api/attachments', auth, wrap(async (req, res) => {
  const b = req.body || {};
  const entityId = parseId(b.entity_id, 'entity_id', 'السجل');
  const att = validateAttachment(b);
  await assertAttachAccess(pool, req.user, b.entity, entityId);
  const { rows } = await q(
    'INSERT INTO attachments(entity,entity_id,filename,mime,data) VALUES($1,$2,$3,$4,$5) RETURNING id,entity,entity_id,filename,mime,created_at',
    [b.entity, entityId, att.filename, att.mime, att.data]);
  res.json(rows[0]);
}));
app.get('/api/attachments', auth, wrap(async (req, res) => {
  const entityId = parseId(req.query.entity_id, 'entity_id', 'السجل');
  await assertAttachAccess(pool, req.user, req.query.entity, entityId);
  const { rows } = await q(
    'SELECT id,entity,entity_id,filename,mime,created_at FROM attachments WHERE entity=$1 AND entity_id=$2 ORDER BY id DESC',
    [req.query.entity, entityId]);
  res.json(rows);
}));
app.get('/api/attachments/:id/download', auth, wrap(async (req, res) => {
  const id = parseId(req.params.id);
  const { rows } = await q('SELECT * FROM attachments WHERE id=$1', [id]);
  if (!rows[0]) return res.status(404).json({ error: 'غير موجود' });
  await assertAttachAccess(pool, req.user, rows[0].entity, rows[0].entity_id);
  const m = String(rows[0].data || '').match(/^data:([^;]+);base64,(.*)$/s);
  const buf = m ? Buffer.from(m[2], 'base64') : Buffer.from(String(rows[0].data || ''), 'base64');
  const mime = ALLOWED_MIME.has((rows[0].mime || '').toLowerCase())
    ? rows[0].mime.toLowerCase() : 'application/octet-stream';
  res.setHeader('Content-Type', mime);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Disposition',
    `attachment; filename*=UTF-8''${encodeURIComponent(rows[0].filename || 'attachment')}`);
  res.send(buf);
}));

// ---------- backup / restore ----------
const BACKUP_TABLES = ['users','properties','units','lands','tenants','contracts','installments','payments','expenses','maintenance','tasks','attachments','audit_log','counters'];
const TABLE_COLUMNS = {
  users: ['id','username','pass_hash','name','role','permissions','active','archived','created_at'],
  properties: ['id','name','type','city','district','deed_number','notes','archived','created_at'],
  units: ['id','property_id','name','type','floor','rooms','rent','elec_meter','water_meter','status','notes','archived','created_at'],
  lands: ['id','name','deed_number','city','district','area','price','status','notes','archived','created_at'],
  tenants: ['id','name','phone','national_id','email','notes','archived','created_at'],
  contracts: ['id','contract_number','tenant_id','unit_id','start_date','end_date','rent_amount','payment_cycle','status','deposit','notes','archived','created_at'],
  installments: ['id','contract_id','seq','due_date','amount','paid_amount','status','created_at'],
  payments: ['id','installment_id','contract_id','amount','paid_at','method','receipt_number','notes','created_by','created_at','client_key'],
  expenses: ['id','property_id','title','amount','expense_date','category','notes','archived','created_at'],
  maintenance: ['id','property_id','unit_id','title','team','warehouse','cost','status','notes','archived','created_at'],
  tasks: ['id','title','notes','due_date','status','archived','created_at'],
  attachments: ['id','entity','entity_id','filename','mime','data','created_at'],
  audit_log: ['id','user_id','action','entity','entity_id','reason','created_at'],
  counters: ['name','value'],
};
const TABLE_REQUIRED = {
  users: ['id','username','pass_hash'], properties: ['id','name'], units: ['id','name'],
  lands: ['id','name'], tenants: ['id','name'], contracts: ['id','rent_amount'],
  installments: ['id','amount'], payments: ['id','amount','paid_at'], expenses: ['id','title','amount'],
  maintenance: ['id','title'], tasks: ['id','title'], attachments: ['id','entity','entity_id'],
  audit_log: ['id'], counters: ['name','value'],
};
function validateBackup(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body))
    throw bad('ملف النسخة الاحتياطية غير صحيح');
  const tables = body.tables;
  if (!tables || typeof tables !== 'object' || Array.isArray(tables))
    throw bad('ملف النسخة الاحتياطية لا يحتوي جداول (tables)');
  for (const t of Object.keys(tables))
    if (!BACKUP_TABLES.includes(t)) throw bad('جدول غير معروف في النسخة: ' + t);
  for (const t of BACKUP_TABLES)
    if (!Array.isArray(tables[t]))
      throw bad(`النسخة ناقصة: جدول ${t} غير موجود — لن تُستعاد نسخة جزئية`);
  let totalRows = 0;
  for (const t of BACKUP_TABLES) {
    const rows = tables[t];
    totalRows += rows.length;
    if (rows.length > 200000) throw bad(`جدول ${t} أكبر من الحد المسموح`);
    const ids = new Set();
    for (const row of rows) {
      if (!row || typeof row !== 'object' || Array.isArray(row))
        throw bad(`صف غير صحيح في جدول ${t}`);
      for (const col of Object.keys(row))
        if (!TABLE_COLUMNS[t].includes(col))
          throw bad(`عمود غير مسموح في جدول ${t}: ${col}`);
      for (const col of TABLE_REQUIRED[t])
        if (row[col] === undefined || row[col] === null || row[col] === '')
          throw bad(`حقل مطلوب ناقص في جدول ${t}: ${col}`);
      for (const [col, v] of Object.entries(row)) {
        if (v === null) continue;
        if (col === 'permissions') {
          if (typeof v !== 'object' || Array.isArray(v)) throw bad('صلاحيات مستخدم غير صحيحة في النسخة');
          cleanPermissions(v);
        } else if (typeof v === 'object') throw bad(`قيمة غير صحيحة في ${t}.${col}`);
        else if (typeof v === 'number' && !Number.isFinite(v)) throw bad(`رقم غير صحيح في ${t}.${col}`);
        else if (typeof v === 'string' && v.length > 20 * 1024 * 1024) throw bad(`قيمة ضخمة في ${t}.${col}`);
      }
      if (t !== 'counters') {
        const id = parseId(row.id, 'id', 'المعرّف');
        if (ids.has(id)) throw bad(`معرّف مكرر في جدول ${t}: ${id}`);
        ids.add(id);
      }
    }
  }
  if (totalRows > 500000) throw bad('النسخة الاحتياطية أكبر من الحد المسموح');
  // حماية من قفل النظام: لا بد من مدير مفعّل واحد على الأقل
  const admins = tables.users.filter(u => u.role === 'admin' && u.active !== false);
  if (!tables.users.length || !admins.length)
    throw bad('النسخة لا تحتوي مديرًا مفعّلًا — رُفضت الاستعادة حتى لا يُقفل النظام');
  const usernames = new Set();
  for (const u of tables.users) {
    cleanUsername(u.username);
    if (usernames.has(u.username)) throw bad('اسم مستخدم مكرر في النسخة: ' + u.username);
    usernames.add(u.username);
    if (!/^[0-9a-f]+:[0-9a-f]+$/i.test(String(u.pass_hash)))
      throw bad('بصمة كلمة سر غير صحيحة في النسخة للمستخدم ' + u.username);
    if (u.role !== undefined && !['admin', 'user'].includes(u.role)) throw bad('دور غير صحيح في النسخة');
  }
  for (const c of tables.contracts) {
    if (c.status !== undefined && c.status !== null &&
        !ENTITIES.contracts.fields.status.values.includes(c.status))
      throw bad('حالة عقد غير صحيحة في النسخة');
    if (c.payment_cycle !== undefined && c.payment_cycle !== null &&
        !ENTITIES.contracts.fields.payment_cycle.values.includes(c.payment_cycle))
      throw bad('دورة سداد غير صحيحة في النسخة');
    if (moneyToHalalas(c.rent_amount, 'rent_amount', 'الإيجار') < 0) throw bad('إيجار سالب في النسخة');
  }
  for (const i of tables.installments) {
    const amt = moneyToHalalas(i.amount, 'amount', 'المبلغ');
    const paid = moneyToHalalas(i.paid_amount ?? 0, 'paid_amount', 'المسدد');
    if (amt < 0 || paid < 0 || paid > amt) throw bad('قسط غير متسق في النسخة (مسدد أكبر من المستحق)');
  }
  for (const p of tables.payments)
    if (moneyToHalalas(p.amount, 'amount', 'المبلغ') <= 0) throw bad('دفعة بمبلغ غير صحيح في النسخة');
  for (const c of tables.counters)
    if (typeof c.name !== 'string' || !Number.isInteger(Number(c.value)) || Number(c.value) < 0)
      throw bad('عدّاد غير صحيح في النسخة');
  return tables;
}
app.get('/api/backup', auth, adminOnly, wrap(async (req, res) => {
  const data = await withTx(async client => {
    await client.query('SET TRANSACTION READ ONLY');
    const out = { version: 1, exported_at: new Date().toISOString(), tables: {} };
    for (const t of BACKUP_TABLES)
      out.tables[t] = (await client.query(`SELECT * FROM ${t} ORDER BY ${t === 'counters' ? 'name' : 'id'}`)).rows;
    return out;
  });
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="backup-' + todayStr() + '.json"');
  res.send(JSON.stringify(data));
}));
app.post('/api/restore', auth, adminOnly, wrap(async (req, res) => {
  const tables = validateBackup(req.body); // تحقق كامل قبل لمس أي بيانات
  const currentUserSurvives = tables.users.some(u => Number(u.id) === req.user.id && u.active !== false);
  await withTx(async client => {
    for (const t of [...BACKUP_TABLES].reverse()) await client.query(`DELETE FROM ${t}`);
    for (const t of BACKUP_TABLES) {
      for (const row of tables[t]) {
        const cols = Object.keys(row); // أسماء من قائمة مسموحة فقط (تحققنا أعلاه)
        if (!cols.length) continue;
        await client.query(
          `INSERT INTO ${t}(${cols.join(',')}) VALUES(${cols.map((_, i) => '$' + (i + 1)).join(',')})`,
          cols.map(c => (c === 'permissions' && row[c] && typeof row[c] === 'object')
            ? JSON.stringify(row[c]) : row[c]));
      }
      if (t !== 'counters') {
        const max = (await client.query(`SELECT MAX(id) m FROM ${t}`)).rows[0].m;
        if (max) await client.query(`SELECT setval(pg_get_serial_sequence($1,'id'), $2, true)`, [t, max]);
        else await client.query(`SELECT setval(pg_get_serial_sequence($1,'id'), 1, false)`, [t]);
      }
    }
    // عدّاد السندات لا يقل أبدًا عن أعلى رقم سند مستعاد
    const maxReceipt = tables.payments.reduce((mx, p) => {
      const m = /(\d+)\s*$/.exec(String(p.receipt_number || ''));
      return m ? Math.max(mx, Number(m[1])) : mx;
    }, 0);
    if (maxReceipt > 0)
      await client.query(`INSERT INTO counters(name,value) VALUES('receipt',$1)
        ON CONFLICT(name) DO UPDATE SET value=GREATEST(counters.value,$1)`, [maxReceipt]);
    await audit(client, req.user.id, 'restore', 'backup', null);
  });
  res.json({ ok: true, ...(currentUserSurvives ? {}
    : { warning: 'حسابك الحالي غير موجود في النسخة المستعادة، ستحتاج تسجيل الدخول بحساب منها' }) });
}));
app.get('/api/audit', auth, adminOnly, wrap(async (req, res) => {
  const { rows } = await q(`SELECT a.*, u.username FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 300`);
  res.json(rows);
}));
app.post('/api/seed-demo', auth, adminOnly, wrap(async (req, res) => {
  const existing = (await q('SELECT count(*)::int c FROM properties')).rows[0].c;
  if (existing > 0) return res.json({ ok: true, seeded: false, message: 'توجد بيانات بالفعل، لم تُضف بيانات تجريبية' });
  await withTx(async client => {
    const ins = async (sql, params) => (await client.query(sql, params)).rows[0].id;
    const p1 = await ins("INSERT INTO properties(name,type,city,district,deed_number) VALUES('عمارة 1','سكني','سكاكا','الفيصلية','صك-1001') RETURNING id");
    const p2 = await ins("INSERT INTO properties(name,type,city,district,deed_number) VALUES('عمارة 2','سكني','سكاكا','الفيصلية','صك-1002') RETURNING id");
    const p3 = await ins("INSERT INTO properties(name,type,city,district,deed_number) VALUES('مجمع النخيل التجاري','تجاري','سكاكا','طريق الملك فهد','صك-2001') RETURNING id");
    const unitIds = [];
    for (const [pid, n] of [[p1, 4], [p2, 4]]) {
      for (let i = 1; i <= n; i++) {
        unitIds.push(await ins(`INSERT INTO units(property_id,name,type,floor,rooms,rent,elec_meter,water_meter,status)
          VALUES($1,$2,'شقة',$3,3,1500,$4,$5,'متاحة') RETURNING id`,
          [pid, 'شقة ' + i, i <= 2 ? 'أرضي' : 'أول', 'E' + pid + '0' + i, 'W' + pid + '0' + i]));
      }
      await client.query(`INSERT INTO units(property_id,name,type,floor,rooms,rent,status) VALUES($1,'غرفة حارس 1','غرفة حارس','أرضي',1,500,'متاحة')`, [pid]);
    }
    await client.query(`INSERT INTO units(property_id,name,type,floor,rooms,rent,status) VALUES($1,'مكتب 1','مكتب','أول',2,3000,'متاحة')`, [p3]);
    await client.query(`INSERT INTO units(property_id,name,type,floor,rooms,rent,status) VALUES($1,'محل تجاري 2','محل تجاري','أرضي',1,4500,'متاحة')`, [p3]);
    await client.query("INSERT INTO lands(name,deed_number,city,district,area,price,status) VALUES('أرض الفيصلية','صك-3001','سكاكا','الفيصلية',750,900000,'متاحة')");
    const t1 = await ins("INSERT INTO tenants(name,phone,national_id) VALUES('أحمد محمد السالم','0500000001','1000000001') RETURNING id");
    const t2 = await ins("INSERT INTO tenants(name,phone,national_id) VALUES('سارة عبدالله الحربي','0500000002','1000000002') RETURNING id");
    const today = new Date();
    const start = { y: today.getFullYear(), m: today.getMonth() - 1, d: 1 };
    if (start.m < 1) { start.m += 12; start.y--; }
    const startStr = dateStr(start), endStr = dateStr(addMonths(start, 12));
    for (const [tid, uid, num] of [[t1, unitIds[0], 'عقد-001'], [t2, unitIds[1], 'عقد-002']]) {
      const c = (await client.query(`INSERT INTO contracts(contract_number,tenant_id,unit_id,start_date,end_date,rent_amount,payment_cycle,status)
        VALUES($1,$2,$3,$4,$5,18000,'شهري','ساري') RETURNING *`, [num, tid, uid, startStr, endStr])).rows[0];
      await generateInstallments(client, c);
      await syncUnitStatus(client, uid);
    }
    await client.query("INSERT INTO expenses(property_id,title,amount,category) VALUES($1,'صيانة مصعد',850,'صيانة')", [p1]);
    await client.query("INSERT INTO maintenance(property_id,title,team,status,cost) VALUES($1,'إصلاح تسرب مياه','فريق السباكة','قيد التنفيذ',400)", [p1]);
    await client.query("INSERT INTO tasks(title,notes,status) VALUES('متابعة تجديد العقود القريبة','مراجعة العقود المنتهية خلال شهرين','مفتوحة')");
    await audit(client, req.user.id, 'seed-demo', 'system', null);
  });
  res.json({ ok: true, seeded: true });
}));

// ---------- health, 404, central errors ----------
app.get('/api/health', wrap(async (req, res) => {
  try {
    await q('SELECT 1');
    res.json({ ok: true, db: true });
  } catch (e) {
    console.error('health check failed', e.message);
    res.status(503).json({ ok: false, db: false, error: 'قاعدة البيانات غير متاحة' });
  }
}));
app.use((req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'غير موجود' });
  if (req.method !== 'GET') return res.status(404).json({ error: 'غير موجود' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (res.headersSent) return;
  if (err && err.type === 'entity.too.large')
    return res.status(413).json({ error: 'حجم الطلب أكبر من المسموح' });
  if (err instanceof SyntaxError && 'body' in err)
    return res.status(400).json({ error: 'صيغة JSON غير صحيحة' });
  const http = pgErrorToHttp(err);
  if (http) {
    if (http.status >= 500) console.error(err);
    return res.status(http.status).json({ error: http.message, ...(http.field ? { field: http.field } : {}) });
  }
  console.error(err); // التفاصيل في سجل الخادم فقط، لا تُسرَّب للمستخدم
  res.status(500).json({ error: 'حدث خطأ داخلي، حاول لاحقًا' });
});

if (require.main === module) {
  initDb().then(() => app.listen(PORT, () => console.log('برنامج إدارة العقارات يعمل على المنفذ ' + PORT)))
    .catch(e => { console.error('فشل الاتصال بقاعدة البيانات', e.message); process.exit(1); });
}
module.exports = { app, planInstallments, moneyToHalalas, validateEntity, parseCsv };
