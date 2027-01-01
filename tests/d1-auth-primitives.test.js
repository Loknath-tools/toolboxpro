import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import {
  d1CreateAccount, d1GetAccount, d1ChangePassword,
  d1ActivateKey, d1ReservePayment
} from '../lib/d1-auth-primitives.js';

function makeDb() {
  const sql = new DatabaseSync(':memory:');
  sql.exec(`
    CREATE TABLE accounts(email TEXT PRIMARY KEY, record_json TEXT NOT NULL, auth_version INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
    CREATE TABLE premium_keys(code TEXT PRIMARY KEY, email TEXT NOT NULL, record_json TEXT NOT NULL, used_at INTEGER, revoked_at INTEGER, created_at INTEGER NOT NULL);
    CREATE TABLE payments(provider TEXT NOT NULL, payment_id TEXT NOT NULL, email TEXT NOT NULL, activation_key TEXT, record_json TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(provider,payment_id), UNIQUE(activation_key));
    CREATE TABLE password_resets(email TEXT PRIMARY KEY, otp_hash TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL, last_requested_at INTEGER NOT NULL);
    CREATE TABLE webhook_events(provider TEXT NOT NULL,event_id TEXT NOT NULL,status TEXT NOT NULL,record_json TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(provider,event_id));
  `);
  const wrap = (stmt, query) => ({
    query, args: [],
    bind(...args) { return wrapBound(stmt, args, query); },
    first() { return stmt.get(); },
    run() { const r=stmt.run(); return {success:true,meta:{changes:Number(r.changes)}}; }
  });
  function wrapBound(stmt,args,query) {
    return {
      query, args,
      first() { return stmt.get(...args); },
      run() { const r=stmt.run(...args); return {success:true,meta:{changes:Number(r.changes)}}; }
    };
  }
  return {
    prepare(query) { return wrap(sql.prepare(query), query); },
    async batch(items) {
      sql.exec('BEGIN');
      try {
        const out = items.map(item => {
          const stmt = sql.prepare(item.query);
          const r = stmt.run(...item.args);
          return {success:true,meta:{changes:Number(r.changes)}};
        });
        sql.exec('COMMIT'); return out;
      } catch (e) { sql.exec('ROLLBACK'); throw e; }
    },
    close() { sql.close(); }
  };
}

const now = 1_800_000_000_000;
const account = email => ({
  email, salt:'salt0', passwordHash:'hash0', authVersion:0,
  subscriptions:[], isPro:false, expiresAt:0, createdAt:now
});

test('signup insert is unique and preserves first account', async () => {
  const db=makeDb();
  assert.equal(await d1CreateAccount(db,account('a@example.com')),true);
  assert.equal(await d1CreateAccount(db,{...account('a@example.com'),passwordHash:'other'}),false);
  assert.equal((await d1GetAccount(db,'a@example.com')).passwordHash,'hash0');
  db.close();
});

test('password reset consumes OTP once and increments auth version', async () => {
  const db=makeDb(); await d1CreateAccount(db,account('a@example.com'));
  db.prepare('INSERT INTO password_resets VALUES(?,?,?,?,?)').bind('a@example.com','otp-hash',0,Math.floor(now/1000)+600,now).run();
  const first=await d1ChangePassword(db,'a@example.com','otp-hash','salt1','hash1',now);
  const second=await d1ChangePassword(db,'a@example.com','otp-hash','salt2','hash2',now);
  assert.equal(first.ok,true); assert.equal(second.ok,false);
  const saved=await d1GetAccount(db,'a@example.com');
  assert.equal(saved.passwordHash,'hash1'); assert.equal(saved.authVersion,1);
  db.close();
});

test('premium activation claims a key only once', async () => {
  const db=makeDb(); await d1CreateAccount(db,account('a@example.com'));
  db.prepare('INSERT INTO premium_keys(code,email,record_json,created_at) VALUES(?,?,?,?)')
    .bind('ONE-TIME','a@example.com',JSON.stringify({email:'a@example.com',days:30,used:false}),Math.floor(now/1000)).run();
  const a=await d1ActivateKey(db,'a@example.com','ONE-TIME',now);
  const b=await d1ActivateKey(db,'a@example.com','ONE-TIME',now+1);
  assert.equal(a.ok,true); assert.equal(b.ok,false);
  assert.equal((await d1GetAccount(db,'a@example.com')).isPro,true);
  db.close();
});

test('payment reservation is idempotent and rejects buyer mismatch', async () => {
  const db=makeDb();
  const a=await d1ReservePayment(db,'razorpay','pay_1','a@example.com',30,'KEY-1',now);
  const b=await d1ReservePayment(db,'razorpay','pay_1','a@example.com',30,'KEY-2',now+1);
  assert.equal(a.activationKey,'KEY-1'); assert.equal(b.activationKey,'KEY-1');
  await assert.rejects(()=>d1ReservePayment(db,'razorpay','pay_1','b@example.com',30,'KEY-3',now+2));
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM premium_keys').first().n,1);
  db.close();
});
