'use strict';
/*
 * اختبارات آلية ضد خادم يعمل فعليًا + PostgreSQL حقيقي مضمّن (embedded-postgres)
 * يُثبَّت في /tmp فقط ولا يدخل اعتماديات الإنتاج.
 * التشغيل: node test/verify.js
 * ملاحظة: PostgreSQL يرفض العمل كـroot، لذا عند التشغيل كـroot يُشغَّل مشغّل
 * القاعدة كمستخدم postgres (uid 1000) أو nobody إن لم يوجد.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync, execSync } = require('child_process');

const APP_DIR = path.join(__dirname, '..');
const PG_HOME = '/tmp/amlak-verify-pg';
const PG_PORT = 55440 + Math.floor(Math.random() * 400);
const APP_PORT = 3400 + Math.floor(Math.random() * 400);
const BASE = `http://127.0.0.1:${APP_PORT}`;

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra) {
  if (cond) { passed++; console.log('  ✓', name); }
  else { failed++; failures.push(name); console.log('  ✗', name, extra !== undefined ? JSON.stringify(extra).slice(0, 300) : ''); }
}
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const halalas = v => Math.round(Number(v) * 100);

function ensureEmbeddedPg() {
  const mod = path.join(PG_HOME, 'node_modules', 'embedded-postgres', 'dist', 'index.js');
  if (fs.existsSync(mod)) return mod;
  const alt = '/tmp/pgtest/node_modules/embedded-postgres/dist/index.js';
  if (fs.existsSync(alt)) return alt;
  console.log('تثبيت embedded-postgres في', PG_HOME, '(للاختبار فقط)…');
  fs.mkdirSync(PG_HOME, { recursive: true });
  execSync('npm init -y >/dev/null 2>&1; npm i embedded-postgres --no-audit --no-fund',
    { cwd: PG_HOME, stdio: 'inherit', timeout: 300000 });
  return mod;
}

async function startPg() {
  const mod = ensureEmbeddedPg();
  // مجلد بيانات القاعدة: أول مكان مؤقت فيه مساحة كافية (/tmp قد يكون tmpfs صغيرًا)
  let work = null;
  for (const base of ['/dev/shm', os.tmpdir()]) {
    try {
      const st = fs.statfsSync(base);
      if (st.bavail * st.bsize < 200 * 1024 * 1024) continue;
      work = fs.mkdtempSync(path.join(base, 'amlak-verify-'));
      break;
    } catch {}
  }
  if (!work) work = fs.mkdtempSync(path.join(os.tmpdir(), 'amlak-verify-'));
  const dataDir = path.join(work, 'data');
  const runner = path.join(work, 'pg-runner.mjs');
  fs.writeFileSync(runner, `
import EmbeddedPostgres from ${JSON.stringify('file://' + mod)};
const pg = new EmbeddedPostgres({ databaseDir: process.argv[2], user: 'amlak',
  password: 'amlak-test', port: Number(process.argv[3]), persistent: false,
  initdbFlags: ['--locale=C.utf8', '--encoding=UTF8'] });
await pg.initialise(); await pg.start(); await pg.createDatabase('amlak_test'); await pg.createDatabase('amlak_test2');
console.log('READY');
process.on('SIGTERM', async () => { try { await pg.stop(); } finally { process.exit(0); } });
setInterval(() => {}, 1 << 30);
`);
  fs.chmodSync(runner, 0o644);
  const opts = { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, HOME: '/tmp' } };
  if (process.getuid && process.getuid() === 0) {
    // PostgreSQL لا يعمل كـroot
    let uid = 65534, gid = 65534;
    try {
      const line = fs.readFileSync('/etc/passwd', 'utf8').split('\n')
        .find(l => l.startsWith('postgres:'));
      if (line) { uid = Number(line.split(':')[2]); gid = Number(line.split(':')[3]); }
    } catch {}
    fs.chownSync(work, uid, gid);
    opts.uid = uid; opts.gid = gid;
    // جعل حزمة القاعدة قابلة للقراءة/التنفيذ من مستخدم القاعدة
    try { execSync(`chmod -R a+rX ${JSON.stringify(path.dirname(path.dirname(path.dirname(mod))))}`); } catch {}
  }
  const child = spawn(process.execPath, [runner, dataDir, String(PG_PORT)], opts);
  let log = '';
  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error('مهلة بدء PostgreSQL\n' + log)), 120000);
    child.stdout.on('data', d => { log += d; if (log.includes('READY')) { clearTimeout(to); resolve(); } });
    child.stderr.on('data', d => { log += d; });
    child.on('exit', c => { clearTimeout(to); reject(new Error('خرج مشغّل PostgreSQL برمز ' + c + '\n' + log)); });
  });
  return { child, work };
}

function makeClient() {
  let cookie = '';
  return {
    setCookie(c) { cookie = c; },
    async req(method, p, body) {
      const res = await fetch(BASE + p, {
        method,
        headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const setCookie = res.headers.get('set-cookie');
      if (setCookie && setCookie.startsWith('session=') && !setCookie.startsWith('session=;'))
        cookie = setCookie.split(';')[0];
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch {}
      return { status: res.status, json, text, headers: res.headers };
    },
    get(p) { return this.req('GET', p); },
    post(p, b) { return this.req('POST', p, b ?? {}); },
    put(p, b) { return this.req('PUT', p, b); },
    del(p, b) { return this.req('DELETE', p, b ?? {}); },
  };
}

async function main() {
  const pg = await startPg();
  console.log('PostgreSQL المضمّن يعمل على المنفذ', PG_PORT);
  const server = spawn(process.execPath, ['server.js'], {
    cwd: APP_DIR,
    env: { ...process.env, PORT: String(APP_PORT), NODE_ENV: 'test',
      DATABASE_URL: `postgres://amlak:amlak-test@127.0.0.1:${PG_PORT}/amlak_test`,
      SESSION_SECRET: 'verify-secret-0123456789-abcdefghij',
      ADMIN_USERNAME: 'admin', ADMIN_PASSWORD: 'admin-pass-123' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let serverLog = '';
  server.stdout.on('data', d => serverLog += d);
  server.stderr.on('data', d => serverLog += d);
  try {
    const anon = makeClient();
    let health = null;
    for (let i = 0; i < 60; i++) {
      try { health = await anon.get('/api/health'); if (health.status === 200) break; } catch {}
      await new Promise(r => setTimeout(r, 500));
    }
    console.log('\n— الصحة والدخول —');
    check('health يفحص قاعدة البيانات فعليًا', health && health.status === 200 && health.json.db === true, health && health.json);
    check('طلب بلا دخول = 401', (await anon.get('/api/properties')).status === 401);
    const badLogin = await anon.post('/api/login', { username: 'admin', password: 'wrong-pass' });
    check('دخول خاطئ = 401', badLogin.status === 401, badLogin.json);
    const admin = makeClient();
    const login = await admin.post('/api/login', { username: 'admin', password: 'admin-pass-123' });
    check('دخول صحيح', login.status === 200 && login.json.user.role === 'admin', login.json);
    check('كوكي HttpOnly', /HttpOnly/i.test(login.headers.get('set-cookie') || ''));
    check('headers أمان موجودة', !!login.headers.get('x-content-type-options') && !!login.headers.get('content-security-policy'));
    const tampered = makeClient(); tampered.setCookie('session=abc.x');
    check('كوكي قصير/مزوّر لا ينهار الخادم = 401', (await tampered.get('/api/me')).status === 401);

    console.log('\n— التحقق من المدخلات —');
    let r = await admin.post('/api/properties', { type: 'سكني' });
    check('عقار بلا اسم = 400 مع field', r.status === 400 && r.json.field === 'name', r.json);
    r = await admin.post('/api/properties', { name: 'س', type: 'قصر' });
    check('قيمة enum غير مسموحة = 400', r.status === 400 && r.json.field === 'type', r.json);
    const prop = (await admin.post('/api/properties', { name: 'عمارة الاختبار', type: 'سكني', city: 'سكاكا' })).json;
    check('إنشاء عقار', !!prop.id, prop);
    r = await admin.post('/api/units', { property_id: prop.id, name: 'شقة 1', rent: -100 });
    check('إيجار وحدة سالب = 400', r.status === 400 && r.json.field === 'rent', r.json);
    r = await admin.post('/api/units', { property_id: 999999, name: 'شقة' });
    check('مفتاح خارجي غير موجود = 400', r.status === 400 && r.json.field === 'property_id', r.json);
    r = await admin.post('/api/units', { property_id: prop.id, name: 'شقة', rooms: 2.5 });
    check('غرف كسرية = 400', r.status === 400, r.json);
    const unit1 = (await admin.post('/api/units', { property_id: prop.id, name: 'شقة 1', type: 'شقة', rent: 1500 })).json;
    const unit2 = (await admin.post('/api/units', { property_id: prop.id, name: 'شقة 2', type: 'شقة', rent: 1000 })).json;
    const unit3 = (await admin.post('/api/units', { property_id: prop.id, name: 'شقة 3', type: 'شقة', rent: 1000 })).json;
    check('إنشاء وحدات', !!(unit1.id && unit2.id && unit3.id));
    r = await admin.post('/api/tenants', { name: 'مستأجر', email: 'not-an-email' });
    check('بريد غير صحيح = 400', r.status === 400 && r.json.field === 'email', r.json);
    r = await admin.post('/api/tenants', { name: 'مستأجر', phone: 'abc' });
    check('جوال غير صحيح = 400', r.status === 400 && r.json.field === 'phone', r.json);
    const tenant = (await admin.post('/api/tenants',
      { name: 'أحمد الاختبار', phone: '0501234567', email: 'ahmad@example.com' })).json;
    const tenant2 = (await admin.post('/api/tenants', { name: 'سارة الاختبار', phone: '0507654321' })).json;
    check('إنشاء مستأجرين', !!(tenant.id && tenant2.id));
    r = await admin.post('/api/expenses', { title: 'مصروف', amount: -50 });
    check('مصروف سالب = 400', r.status === 400 && r.json.field === 'amount', r.json);
    r = await admin.post('/api/expenses', { title: 'مصروف', amount: 0 });
    check('مصروف صفري = 400', r.status === 400, r.json);
    const prop2 = (await admin.post('/api/properties', { name: 'عمارة ثانية', type: 'تجاري' })).json;
    r = await admin.post('/api/maintenance', { title: 'إصلاح', property_id: prop2.id, unit_id: unit1.id });
    check('صيانة: وحدة لا تتبع العقار = 400', r.status === 400 && r.json.field === 'unit_id', r.json);

    console.log('\n— العقود والأقساط —');
    r = await admin.post('/api/contracts', { tenant_id: tenant.id, unit_id: unit1.id,
      start_date: '2025-02-01', end_date: '2025-01-01', rent_amount: 12000 });
    check('نهاية قبل بداية = 400', r.status === 400 && r.json.field === 'end_date', r.json);
    r = await admin.post('/api/contracts', { tenant_id: tenant.id, unit_id: unit1.id,
      start_date: '2025-01-31', end_date: '2026-01-31', rent_amount: 0 });
    check('إيجار صفري = 400', r.status === 400 && r.json.field === 'rent_amount', r.json);
    r = await admin.post('/api/contracts', { tenant_id: tenant.id, unit_id: unit1.id,
      start_date: '2025-02-30', end_date: '2026-01-31', rent_amount: 12000 });
    check('تاريخ غير موجود (30 فبراير) = 400', r.status === 400, r.json);
    const contract = (await admin.post('/api/contracts', { contract_number: 'عقد-اختبار-1',
      tenant_id: tenant.id, unit_id: unit1.id, start_date: '2025-01-31', end_date: '2026-01-31',
      rent_amount: 10000.01, payment_cycle: 'شهري', status: 'ساري' })).json;
    check('إنشاء عقد + توليد 12 قسطًا', !!contract.id && contract.installments_created === 12, contract);
    let inst = (await admin.get('/api/installments?contract_id=' + contract.id)).json;
    const sumH = inst.reduce((s, i) => s + halalas(i.amount), 0);
    check('مجموع الأقساط = الإيجار السنوي تمامًا بالهللات', sumH === 1000001, sumH);
    check('استحقاق 31 يناير -> 28 فبراير -> 31 مارس',
      String(inst[1].due_date).slice(0, 10) === '2025-02-28' && String(inst[2].due_date).slice(0, 10) === '2025-03-31',
      inst.slice(0, 3).map(i => i.due_date));
    check('قسط مستحق في الماضي حالته متأخر ديناميكيًا', inst[0].status === 'متأخر' && inst[0].is_overdue === true, inst[0]);
    let units = (await admin.get('/api/units')).json;
    check('الوحدة أصبحت مؤجرة', units.find(u => u.id === unit1.id).status === 'مؤجرة');
    r = await admin.post('/api/contracts', { tenant_id: tenant2.id, unit_id: unit1.id,
      start_date: '2025-06-01', end_date: '2026-06-01', rent_amount: 12000, status: 'ساري' });
    check('حجز/تأجير مزدوج متداخل = 400', r.status === 400 && r.json.field === 'unit_id', r.json);
    r = await admin.post('/api/contracts', { tenant_id: tenant2.id, unit_id: unit1.id,
      start_date: '2025-06-01', end_date: '2025-12-01', rent_amount: 12000, status: 'حجز' });
    check('حجز متداخل مع عقد سارٍ = 400', r.status === 400, r.json);
    // عقد جزئي: 6 أشهر ربع سنوي
    const c2 = (await admin.post('/api/contracts', { tenant_id: tenant2.id, unit_id: unit2.id,
      start_date: '2026-01-01', end_date: '2026-07-01', rent_amount: 12000,
      payment_cycle: 'ربع سنوي', status: 'ساري' })).json;
    const inst2 = (await admin.get('/api/installments?contract_id=' + c2.id)).json;
    check('عقد 6 أشهر: قسطان مجموعهما نصف السنوي',
      inst2.length === 2 && inst2.reduce((s, i) => s + halalas(i.amount), 0) === 600000, inst2);
    // عقد كسري: شهر ونصف
    const c3 = (await admin.post('/api/contracts', { tenant_id: tenant2.id, unit_id: unit3.id,
      start_date: '2026-01-01', end_date: '2026-02-15', rent_amount: 12000,
      payment_cycle: 'شهري', status: 'ساري' })).json;
    const inst3 = (await admin.get('/api/installments?contract_id=' + c3.id)).json;
    check('عقد شهر ونصف: المجموع 1500 (1000+500)',
      inst3.length === 2 && eq(inst3.map(i => halalas(i.amount)), [100000, 50000]), inst3);
    // تعديل بلا مدفوعات يعيد التوليد
    r = await admin.put('/api/contracts/' + c3.id, { rent_amount: 24000 });
    const inst3b = (await admin.get('/api/installments?contract_id=' + c3.id)).json;
    check('تعديل عقد بلا مدفوعات يعيد توليد الأقساط',
      r.status === 200 && inst3b.reduce((s, i) => s + halalas(i.amount), 0) === 300000, r.json);
    await admin.put('/api/contracts/' + c3.id, { rent_amount: 12000 });

    console.log('\n— السداد —');
    const first = inst[0];
    const firstH = halalas(first.amount);
    r = await admin.post('/api/payments', { installment_id: first.id, amount: -10 });
    check('سداد سالب = 400', r.status === 400, r.json);
    r = await admin.post('/api/payments', { installment_id: first.id, amount: 0 });
    check('سداد صفري = 400', r.status === 400, r.json);
    r = await admin.post('/api/payments', { installment_id: first.id, amount: (firstH + 100) / 100 });
    check('تجاوز المتبقي = 400', r.status === 400 && r.json.field === 'amount', r.json);
    r = await admin.post('/api/payments', { installment_id: first.id, amount: 10, paid_at: '2099-01-01' });
    check('تاريخ سداد مستقبلي = 400', r.status === 400 && r.json.field === 'paid_at', r.json);
    const pay1 = await admin.post('/api/payments',
      { installment_id: first.id, amount: 100, method: 'تحويل بنكي', client_key: 'verify-pay-0001' });
    check('سداد جزئي + سند-0001 (لا فجوات رغم محاولات فاشلة قبلها)',
      pay1.status === 200 && pay1.json.payment.receipt_number === 'سند-0001', pay1.json);
    check('حالة القسط بعد جزئي (متأخر لأنه مستحق قديمًا) والمتبقي صحيح',
      pay1.json.installment.remaining === (firstH - 10000) / 100, pay1.json.installment);
    const payDup = await admin.post('/api/payments',
      { installment_id: first.id, amount: 100, method: 'تحويل بنكي', client_key: 'verify-pay-0001' });
    check('إعادة إرسال بنفس client_key لا تكرر السداد',
      payDup.status === 200 && payDup.json.idempotent === true &&
      payDup.json.payment.id === pay1.json.payment.id, payDup.json);
    r = await admin.post('/api/payments',
      { installment_id: first.id, amount: 50, client_key: 'verify-pay-0001' });
    check('client_key نفسه بمبلغ مختلف = 409', r.status === 409, r.json);
    const pay2 = await admin.post('/api/payments',
      { installment_id: first.id, amount: (firstH - 10000) / 100, method: 'نقدًا' });
    check('إكمال القسط + سند-0002 متسلسل',
      pay2.status === 200 && pay2.json.payment.receipt_number === 'سند-0002' &&
      pay2.json.installment.status === 'مسدد', pay2.json);
    r = await admin.post('/api/payments', { installment_id: first.id, amount: 1 });
    check('سداد قسط مسدد بالكامل = 400', r.status === 400, r.json);
    r = await admin.put('/api/contracts/' + contract.id, { rent_amount: 20000 });
    check('تعديل مبلغ عقد عليه مدفوعات = 400', r.status === 400, r.json);
    r = await admin.put('/api/contracts/' + contract.id, { notes: 'ملاحظة جديدة' });
    check('تعديل ملاحظات عقد عليه مدفوعات مسموح', r.status === 200, r.json);
    const statement = (await admin.get('/api/tenants/' + tenant.id + '/statement')).json;
    check('كشف حساب المستأجر متسق بالهللات',
      halalas(statement.totals.due) === 1000001 && halalas(statement.totals.paid) === firstH, statement.totals);

    const second = inst[1];
    const parallel = await Promise.all([
      admin.post('/api/payments', { installment_id: second.id, amount: Number(second.amount), method: 'شبكة' }),
      admin.post('/api/payments', { installment_id: second.id, amount: Number(second.amount), method: 'شبكة' }),
    ]);
    check('سدادان متوازيان على نفس القسط: واحد فقط ينجح (قفل FOR UPDATE)',
      eq(parallel.map(p => p.status).sort(), [200, 400]), parallel.map(p => p.status));

    console.log('\n— إخلاء/أرشفة/حذف —');
    r = await admin.put('/api/contracts/' + c2.id, { status: 'إخلاء' });
    units = (await admin.get('/api/units')).json;
    check('إخلاء يحرر الوحدة', r.status === 200 && units.find(u => u.id === unit2.id).status === 'متاحة', r.json);
    // أرشفة عقد نشط ثم عقد جديد ثم استعادة متعارضة
    await admin.post('/api/contracts/' + c3.id + '/archive', {});
    units = (await admin.get('/api/units')).json;
    check('أرشفة عقد نشط تحرر الوحدة', units.find(u => u.id === unit3.id).status === 'متاحة');
    const c4 = (await admin.post('/api/contracts', { tenant_id: tenant.id, unit_id: unit3.id,
      start_date: '2026-01-10', end_date: '2026-03-10', rent_amount: 12000, status: 'حجز' })).json;
    check('عقد جديد بعد الأرشفة ممكن', !!c4.id, c4);
    units = (await admin.get('/api/units')).json;
    check('حجز يجعل الوحدة محجوزة', units.find(u => u.id === unit3.id).status === 'محجوزة');
    r = await admin.post('/api/contracts/' + c3.id + '/restore', {});
    check('استعادة عقد متداخل مع حجز قائم = 400', r.status === 400, r.json);
    r = await admin.del('/api/properties/' + prop.id, { reason: 'اختبار' });
    check('حذف عقار مرتبط بوحدات = 400', r.status === 400, r.json);
    r = await admin.del('/api/contracts/' + contract.id, { reason: 'اختبار' });
    check('حذف عقد عليه مدفوعات = 400', r.status === 400, r.json);
    r = await admin.del('/api/contracts/' + c4.id, { reason: 'اختبار' });
    units = (await admin.get('/api/units')).json;
    check('حذف عقد بلا مدفوعات يحرر الوحدة',
      r.status === 200 && units.find(u => u.id === unit3.id).status === 'متاحة', r.json);
    const race = await Promise.all([1, 2].map(() =>
      admin.post('/api/contracts', { tenant_id: tenant.id, unit_id: unit3.id,
        start_date: '2027-01-01', end_date: '2027-07-01', rent_amount: 12000, status: 'حجز' })));
    check('عقدان متوازيان على نفس الوحدة: واحد فقط ينجح',
      eq(race.map(x => x.status).sort(), [200, 400]), race.map(x => x.status));
    const winner = race.find(x => x.status === 200).json;
    await admin.del('/api/contracts/' + winner.id, { reason: 'تنظيف اختبار' });
    r = await admin.del('/api/tenants/999999', {});
    check('حذف غير موجود = 404', r.status === 404, r.json);

    console.log('\n— الصلاحيات والبحث والمرفقات —');
    await admin.post('/api/lands', { name: 'أرض الاختبار', area: 750, price: 900000, status: 'متاحة' });
    const mkUser = await admin.post('/api/users', { username: 'clerk', password: 'clerk-pass-123',
      name: 'موظف', role: 'user', permissions: { tenants: true } });
    check('إنشاء مستخدم بصلاحية قسم واحد', mkUser.status === 200, mkUser.json);
    r = await admin.post('/api/users', { username: 'clerk', password: 'clerk-pass-123' });
    check('اسم مستخدم مكرر = 409', r.status === 409, r.json);
    const clerk = makeClient();
    await clerk.post('/api/login', { username: 'clerk', password: 'clerk-pass-123' });
    check('قسم ممنوع = 403', (await clerk.get('/api/lands')).status === 403);
    check('قسم مسموح يعمل', (await clerk.get('/api/tenants')).status === 200);
    const search = (await clerk.get('/api/search?q=' + encodeURIComponent('الاختبار'))).json;
    check('البحث لا يكشف الأقسام الممنوعة',
      search.tenants.length > 0 && search.lands.length === 0 &&
      search.properties.length === 0 && search.units.length === 0, search);
    const searchAdmin = (await admin.get('/api/search?q=' + encodeURIComponent('الاختبار'))).json;
    check('بحث المدير يرى الكل', searchAdmin.lands.length > 0 && searchAdmin.properties.length > 0, searchAdmin);
    const searchWild = (await admin.get('/api/search?q=' + encodeURIComponent('%'))).json;
    check('علامة % في البحث لا تعمل كـwildcard', searchWild.tenants.length === 0, searchWild);
    const png = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=';
    r = await clerk.post('/api/attachments',
      { entity: 'lands', entity_id: 1, filename: 'x.png', mime: 'image/png', data: png });
    check('مرفق لقسم ممنوع = 403', r.status === 403, r.json);
    r = await clerk.post('/api/attachments',
      { entity: 'tenants', entity_id: tenant.id, filename: 'هوية.png', mime: 'image/png', data: png });
    check('مرفق لقسم مسموح يعمل', r.status === 200 && !!r.json.id, r.json);
    r = await admin.post('/api/attachments',
      { entity: 'tenants', entity_id: tenant.id, filename: 'evil.exe',
        mime: 'application/x-msdownload', data: 'data:application/x-msdownload;base64,TVo=' });
    check('نوع ملف تنفيذي مرفوض = 400', r.status === 400, r.json);

    console.log('\n— الاستيراد —');
    const csv = 'الاسم,الجوال,البريد\nمستورد جيد,0501112223,good@example.com\nمستورد سيئ,0501112224,not-email\n,0501112225,x@example.com\n';
    r = await admin.post('/api/import/tenants', { csv });
    check('استيراد: الصف الجيد يدخل والسيئ يُتخطى مع تقرير',
      r.status === 200 && r.json.inserted === 1 && r.json.skipped === 2 &&
      r.json.errors.length === 2 && r.json.errors[0].row === 3, r.json);
    const csvUnits = 'الوحدة,الغرف,الإيجار,العقار\nشقة مستوردة,3,1200,عمارة الاختبار\nشقة سالبة,2,-5,عمارة الاختبار\n';
    r = await admin.post('/api/import/units', { csv: csvUnits });
    check('استيراد وحدات: تحقق رقمي + ربط بالعقار بالاسم',
      r.status === 200 && r.json.inserted === 1 && r.json.skipped === 1, r.json);

    console.log('\n— النسخ الاحتياطي والاستعادة —');
    const backupRes = await admin.get('/api/backup');
    const backup = backupRes.json;
    check('نسخة احتياطية كاملة الجداول',
      backupRes.status === 200 && backup.tables && backup.tables.contracts.length >= 3, Object.keys(backup.tables || {}));
    const extra = (await admin.post('/api/properties', { name: 'عقار بعد النسخة', type: 'سكني' })).json;
    const corrupted = JSON.parse(JSON.stringify(backup));
    corrupted.tables.properties[0]['name; DROP TABLE users; --'] = 'x';
    r = await admin.post('/api/restore', corrupted);
    check('استعادة بعمود محقون = 400', r.status === 400, r.json);
    let props = (await admin.get('/api/properties')).json;
    check('البيانات لم تُمس بعد استعادة فاشلة', props.some(p => p.id === extra.id));
    const partial = JSON.parse(JSON.stringify(backup));
    delete partial.tables.payments;
    r = await admin.post('/api/restore', partial);
    check('استعادة جزئية (جدول ناقص) = 400', r.status === 400, r.json);
    r = await admin.post('/api/restore', backup);
    check('استعادة نسخة سليمة', r.status === 200 && r.json.ok === true, r.json);
    props = (await admin.get('/api/properties')).json;
    check('بعد الاستعادة: العقار اللاحق اختفى والأصلي موجود',
      !props.some(p => p.id === extra.id) && props.some(p => p.id === prop.id));
    const afterRestore = await admin.post('/api/properties', { name: 'عقار بعد الاستعادة', type: 'سكني' });
    check('sequences مضبوطة بعد الاستعادة (إنشاء بلا تعارض)',
      afterRestore.status === 200 && !!afterRestore.json.id, afterRestore.json);
    const dash = await admin.get('/api/dashboard');
    check('لوحة المعلومات تعمل', dash.status === 200 && typeof dash.json.collected === 'number', dash.json && dash.json.counts);
    const exp = await admin.get('/api/export/tenants');
    check('تصدير CSV يعمل', exp.status === 200 && exp.text.includes('الاسم'));
    // صلاحية التصدير: «التقارير» وحدها لا تكفي لتصدير بيانات المستأجرين
    await admin.post('/api/users', { username: 'repuser', password: 'repuser-pass-123',
      name: 'تقارير فقط', role: 'user', permissions: { reports: true } });
    await admin.post('/api/users', { username: 'repten', password: 'repten-pass-123',
      name: 'تقارير ومستأجرون', role: 'user', permissions: { reports: true, tenants: true } });
    const repOnly = makeClient(); await repOnly.post('/api/login', { username: 'repuser', password: 'repuser-pass-123' });
    const repTen = makeClient(); await repTen.post('/api/login', { username: 'repten', password: 'repten-pass-123' });
    check('«التقارير» فقط: تصدير المستأجرين = 403', (await repOnly.get('/api/export/tenants')).status === 403);
    check('«التقارير» فقط: تصدير التحصيلات = 403', (await repOnly.get('/api/export/payments')).status === 403);
    check('«التقارير» فقط: التقرير نفسه يعمل', (await repOnly.get('/api/reports')).status === 200);
    check('«التقارير»+«المستأجرون»: تصدير المستأجرين يعمل', (await repTen.get('/api/export/tenants')).status === 200);
    check('«التقارير»+«المستأجرون»: تصدير التحصيلات = 403', (await repTen.get('/api/export/payments')).status === 403);
    check('مستخدم المستأجرين فقط (بلا تقارير): التصدير = 403', (await clerk.get('/api/export/tenants')).status === 403);

    console.log('\n— حماية الدخول والإنتاج —');
    const ghost = makeClient();
    let lastStatus = 0;
    for (let i = 0; i < 11; i++)
      lastStatus = (await ghost.post('/api/login', { username: 'ghost-user', password: 'wrong-pass' })).status;
    check('حد محاولات تسجيل الدخول = 429 بعد 10', lastStatus === 429, lastStatus);
    const prod = spawnSync(process.execPath, ['server.js'], {
      cwd: APP_DIR, timeout: 15000,
      env: { ...process.env, NODE_ENV: 'production', SESSION_SECRET: 'change-me-in-production',
        DATABASE_URL: 'postgres://x:x@127.0.0.1:1/x', PORT: '3999' },
      encoding: 'utf8',
    });
    check('رفض SESSION_SECRET الافتراضي في الإنتاج',
      prod.status === 1 && /SESSION_SECRET/.test(prod.stderr || ''), { status: prod.status, err: prod.stderr });
    // الثغرة الأصلية: Docker بلا .env وبلا NODE_ENV والسر 'change-this-secret' — يجب الرفض الآن
    const runBoot = env => spawnSync(process.execPath, ['server.js'], { cwd: APP_DIR, timeout: 15000,
      env: { PATH: process.env.PATH, DATABASE_URL: 'postgres://x:x@127.0.0.1:1/x', PORT: '3998', ...env }, encoding: 'utf8' });
    const noEnv = runBoot({ SESSION_SECRET: 'change-this-secret' });
    check('NODE_ENV غير مضبوط + السر الافتراضي القديم = رفض', noEnv.status === 1 && /SESSION_SECRET/.test(noEnv.stderr || ''), noEnv.stderr);
    const noSecret = runBoot({});
    check('NODE_ENV غير مضبوط + بلا سر = رفض', noSecret.status === 1 && /SESSION_SECRET/.test(noSecret.stderr || ''), noSecret.stderr);
    const shortSecret = runBoot({ SESSION_SECRET: 'abc123' });
    check('سر قصير = رفض', shortSecret.status === 1, shortSecret.stderr);
    const tmpl = runBoot({ SESSION_SECRET: 'غيّر-هذا-السر-إلى-نص-طويل-عشوائي-جدًا-جدًا-جدًا' });
    check('نص القالب من .env.example كسر = رفض', tmpl.status === 1, tmpl.stderr);
    // كلمة سر المدير: يُرفض الافتراضي عند إنشاء المدير الأول (يتطلب قاعدة نظيفة)
    // قاعدة نظيفة ثانية (بلا مستخدمين) لاختبار إنشاء المدير الأول
    {
      const strongSecret = 'a'.repeat(16) + 'B'.repeat(16) + '1234';
      const db2 = `postgres://amlak:amlak-test@127.0.0.1:${PG_PORT}/amlak_test2`;
      const weakAdmin = runBoot({ SESSION_SECRET: strongSecret, DATABASE_URL: db2, ADMIN_PASSWORD: 'admin123' });
      check('admin123 كلمة سر مدير في الإنتاج = رفض', weakAdmin.status === 1 && /ADMIN_PASSWORD/.test(weakAdmin.stderr || ''), weakAdmin.stderr);
      const noAdminPw = runBoot({ SESSION_SECRET: strongSecret, DATABASE_URL: db2 });
      check('بلا ADMIN_PASSWORD في الإنتاج = رفض', noAdminPw.status === 1 && /ADMIN_PASSWORD/.test(noAdminPw.stderr || ''), noAdminPw.stderr);
    }
  } finally {
    server.kill('SIGTERM');
    pg.child.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 800));
    try { fs.rmSync(pg.work, { recursive: true, force: true }); } catch {}
    if (failed) console.log('\nسجل الخادم (آخر 2000 حرف):\n', serverLog.slice(-2000));
  }
  console.log(`\nالنتيجة: ${passed} ناجح، ${failed} فاشل`);
  if (failures.length) console.log('الفاشلة:', failures.join(' | '));
  process.exit(failed ? 1 : 0);
}

main().catch(e => { console.error('خطأ في سكربت الاختبار:', e); process.exit(2); });
