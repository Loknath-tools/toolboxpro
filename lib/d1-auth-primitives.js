/**
 * D1 atomic primitives for World Tool Box Pro.
 *
 * These helpers are intentionally separate from the KV-backed production routes.
 * Do not enable them until the D1 snapshot has been reconciled with live KV data.
 */
const DAY_MS = 86400000;

export async function d1CreateAccount(db, user) {
  const result = await db.prepare(
    `INSERT OR IGNORE INTO accounts (email, record_json, auth_version, created_at)
     VALUES (?, ?, ?, ?)`
  ).bind(user.email, JSON.stringify(user), Number(user.authVersion || 0), Math.floor(user.createdAt / 1000)).run();

  if (!result.success) throw new Error('D1 account insert failed');
  return Number(result.meta?.changes || 0) === 1;
}

export async function d1GetAccount(db, email) {
  const row = await db.prepare(
    'SELECT record_json, auth_version FROM accounts WHERE email = ?'
  ).bind(email).first();
  if (!row) return null;
  const account = JSON.parse(row.record_json);
  account.authVersion = Number(row.auth_version || 0);
  return account;
}

export async function d1ChangePassword(db, email, otp, newSalt, newPasswordHash, now = Date.now()) {
  // Consume a valid OTP and update the account in one D1 transaction.
  const reset = await db.prepare(
    `SELECT otp_hash, expires_at, attempts FROM password_resets
     WHERE email = ?`
  ).bind(email).first();
  if (!reset || Number(reset.expires_at) <= Math.floor(now / 1000) || Number(reset.attempts) >= 5) {
    return { ok: false, reason: 'invalid_or_expired' };
  }

  const account = await d1GetAccount(db, email);
  if (!account) return { ok: false, reason: 'account_not_found' };

  // Caller supplies the already constant-time-verified OTP hash; this method
  // uses a conditional delete so concurrent reset requests cannot both succeed.
  const updated = {
    ...account,
    salt: newSalt,
    passwordHash: newPasswordHash,
    authVersion: Number(account.authVersion || 0) + 1,
    passwordChangedAt: now
  };
  const batch = await db.batch([
    db.prepare(
      `UPDATE accounts SET record_json = ?, auth_version = auth_version + 1
       WHERE email = ? AND auth_version = ?
         AND EXISTS (
           SELECT 1 FROM password_resets
           WHERE email = ? AND otp_hash = ? AND expires_at > ? AND attempts < 5
         )`
    ).bind(JSON.stringify(updated), email, Number(account.authVersion || 0), email, otp, Math.floor(now / 1000)),
    db.prepare(
      `DELETE FROM password_resets
       WHERE email = ? AND otp_hash = ? AND expires_at > ? AND attempts < 5
         AND EXISTS (SELECT 1 FROM accounts WHERE email = ? AND auth_version = ?)`
    ).bind(email, otp, Math.floor(now / 1000), email, Number(account.authVersion || 0) + 1),
  ]);
  const accountChanged = Number(batch?.[0]?.meta?.changes || 0) === 1;
  const otpConsumed = Number(batch?.[1]?.meta?.changes || 0) === 1;
  return { ok: accountChanged && otpConsumed, reason: accountChanged && otpConsumed ? null : 'race_or_expired' };
}

export async function d1ActivateKey(db, email, code, now = Date.now()) {
  const key = await db.prepare(
    'SELECT record_json FROM premium_keys WHERE code = ?'
  ).bind(code).first();
  if (!key) return { ok: false, reason: 'invalid_key' };

  const record = JSON.parse(key.record_json);
  if (record.revoked || record.testOnly) return { ok: false, reason: 'unavailable_key' };
  if (record.used || record.used_at) return { ok: false, reason: 'used_key' };
  if (String(record.email || '').toLowerCase() !== email) return { ok: false, reason: 'wrong_email' };

  const account = await d1GetAccount(db, email);
  if (!account) return { ok: false, reason: 'account_not_found' };
  const subscriptions = Array.isArray(account.subscriptions) ? account.subscriptions : [];
  const activeEnds = subscriptions.filter(x => !x.revoked && Number(x.endsAt) > now).map(x => Number(x.endsAt));
  const startsAt = Math.max(now, ...activeEnds);
  const days = Number(record.days);
  if (![30, 90, 365].includes(days)) return { ok: false, reason: 'invalid_plan' };
  const endsAt = startsAt + days * DAY_MS;
  const updatedKey = {
    ...record, used: true, usedAt: now, accountEmail: email,
    subscriptionStart: startsAt, subscriptionEnd: endsAt
  };
  const updatedSubscriptions = subscriptions.concat([{
    paymentId: record.paymentId || record.saleId || code,
    key: code, startsAt, endsAt, revoked: false, provider: record.provider || 'manual'
  }]);
  const updatedAccount = {
    ...account,
    subscriptions: updatedSubscriptions,
    expiresAt: Math.max(now, ...updatedSubscriptions.filter(x => !x.revoked).map(x => Number(x.endsAt))),
    isPro: true,
    lastActivatedAt: now
  };

  // Conditional key claim is the concurrency gate. Account update is guarded
  // by auth_version to avoid silently overwriting concurrent account changes.
  const result = await db.batch([
    db.prepare(
      `UPDATE premium_keys SET record_json = ?, used_at = ?
       WHERE code = ? AND used_at IS NULL AND revoked_at IS NULL
         AND EXISTS (SELECT 1 FROM accounts WHERE email = ? AND auth_version = ?)`
    ).bind(JSON.stringify(updatedKey), Math.floor(now / 1000), code, email, Number(account.authVersion || 0)),
    db.prepare(
      `UPDATE accounts SET record_json = ?
       WHERE email = ? AND auth_version = ?
         AND EXISTS (
           SELECT 1 FROM premium_keys
           WHERE code = ? AND used_at = ? AND record_json = ?
         )`
    ).bind(JSON.stringify(updatedAccount), email, Number(account.authVersion || 0), code, Math.floor(now / 1000), JSON.stringify(updatedKey))
  ]);
  const keyClaimed = Number(result?.[0]?.meta?.changes || 0) === 1;
  const accountUpdated = Number(result?.[1]?.meta?.changes || 0) === 1;
  if (!keyClaimed || !accountUpdated) return { ok: false, reason: 'race_retry' };
  return { ok: true, user: updatedAccount, daysAdded: days, expiresAt: updatedAccount.expiresAt };
}

export async function d1ReservePayment(db, provider, paymentId, email, days, activationKey, now = Date.now()) {
  if (!['razorpay', 'gumroad'].includes(provider)) throw new Error('Unsupported payment provider');
  if (!paymentId || !email || ![30, 90, 365].includes(days)) throw new Error('Invalid verified payment data');
  const record = { provider, paymentId, email, days, activationKey, createdAt: now, emailSent: false };
  const result = await db.batch([
    db.prepare(
      `INSERT OR IGNORE INTO payments (provider, payment_id, email, activation_key, record_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).bind(provider, paymentId, email, activationKey, JSON.stringify(record), Math.floor(now / 1000)),
    db.prepare(
      `INSERT OR IGNORE INTO premium_keys (code, email, record_json, created_at)
       SELECT activation_key, email, ?, created_at FROM payments
       WHERE provider = ? AND payment_id = ? AND activation_key = ? AND email = ?`
    ).bind(JSON.stringify({
      email, days, used: false, createdAt: now, provider,
      ...(provider === 'razorpay' ? { paymentId } : { saleId: paymentId })
    }), provider, paymentId, activationKey, email)
  ]);
  if (!result?.[0]?.success || !result?.[1]?.success) throw new Error('D1 payment reservation failed');
  const existing = await db.prepare(
    'SELECT email, activation_key, record_json FROM payments WHERE provider = ? AND payment_id = ?'
  ).bind(provider, paymentId).first();
  if (!existing || existing.email !== email) throw new Error('Payment ID already belongs to another buyer');
  const saved = JSON.parse(existing.record_json);
  if (Number(saved.days) !== days) throw new Error('Payment ID already belongs to a different subscription plan');
  const savedKey = await db.prepare(
    'SELECT email, record_json, used_at, revoked_at FROM premium_keys WHERE code = ?'
  ).bind(existing.activation_key).first();
  if (!savedKey || savedKey.email !== email) throw new Error('Reserved payment key is missing or belongs to another buyer');
  const keyRecord = JSON.parse(savedKey.record_json);
  const keyPaymentId = provider === 'razorpay' ? keyRecord.paymentId : keyRecord.saleId;
  if (keyPaymentId !== paymentId || Number(keyRecord.days) !== days) {
    throw new Error('Reserved payment key does not match the verified payment');
  }
  return saved;
}
