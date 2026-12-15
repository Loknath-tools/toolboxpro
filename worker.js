const SITEMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://worldtoolboxpro.lokusdas581.workers.dev/</loc>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, X-Webhook-Secret, X-Razorpay-Signature'
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: cors });
    }

    // Sitemap for Google Search Console
    if (url.pathname === '/sitemap.xml') {
      return new Response(SITEMAP_XML, {
        status: 200,
        headers: {
          'Content-Type': 'application/xml; charset=utf-8',
          'Cache-Control': 'public, max-age=3600'
        }
      });
    }

    // Safe email connectivity test: sends no activation key and creates no payment record.
    if (url.pathname === '/api/test-email') {
      if (request.method !== 'POST') {
        return Response.json(
          { ok: false, error: 'Use POST method' },
          { status: 405, headers: cors }
        );
      }

      if (!env.WEBHOOK_SECRET) {
        return Response.json(
          { ok: false, error: 'WEBHOOK_SECRET is not configured' },
          { status: 503, headers: cors }
        );
      }

      const providedSecret = request.headers.get('x-webhook-secret') || '';
      if (providedSecret !== env.WEBHOOK_SECRET) {
        return Response.json(
          { ok: false, error: 'Unauthorized' },
          { status: 401, headers: cors }
        );
      }

      if (!env.RESEND_API_KEY || !env.FROM_EMAIL) {
        return Response.json(
          { ok: false, error: 'Email configuration missing' },
          { status: 503, headers: cors }
        );
      }

      try {
        const result = await sendTestEmail(env, 'lokusdas581@gmail.com');
        return Response.json(
          { ok: result.ok, sent: result.ok, resendStatus: result.status },
          { status: result.ok ? 200 : 502, headers: cors }
        );
      } catch (err) {
        return Response.json(
          { ok: false, error: 'Email provider request failed' },
          { status: 502, headers: cors }
        );
      }
    }

    // Test-mode Razorpay webhook: validates signature, issues a clearly test-only key,
    // and emails it. Test-only keys are rejected by /api/activate and cannot grant live access.
    if (url.pathname === '/api/payment-webhook-test') {
      if (request.method !== 'POST') {
        return Response.json({ ok: false, error: 'Use POST method' }, { status: 405, headers: cors });
      }
      try {
        if (!env.RAZORPAY_TEST_WEBHOOK_SECRET) {
          return Response.json({ ok: false, error: 'Razorpay test webhook secret is not configured' }, { status: 503, headers: cors });
        }
        if (!env.PRO_CODES_KV || !env.RESEND_API_KEY || !env.FROM_EMAIL) {
          return Response.json({ ok: false, error: 'Test key or email configuration missing' }, { status: 503, headers: cors });
        }
        const rawBody = await request.text();
        const signature = request.headers.get('x-razorpay-signature') || '';
        if (!/^[a-f0-9]{64}$/i.test(signature)) {
          return Response.json({ ok: false, error: 'Invalid webhook signature' }, { status: 401, headers: cors });
        }
        const key = await crypto.subtle.importKey(
          'raw',
          new TextEncoder().encode(env.RAZORPAY_TEST_WEBHOOK_SECRET),
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign']
        );
        const digest = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(rawBody));
        const expected = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
        if (!constantTimeEqual(expected, signature.toLowerCase())) {
          return Response.json({ ok: false, error: 'Test webhook signature mismatch' }, { status: 401, headers: cors });
        }

        const data = JSON.parse(rawBody || '{}');
        if (data.event !== 'payment.captured') {
          return Response.json({ ok: true, test: true, ignored: true, event: data.event || 'unknown' }, { headers: cors });
        }
        const payment = data?.payload?.payment?.entity;
        if (!payment || payment.status !== 'captured' || payment.captured !== true) {
          return Response.json({ ok: true, test: true, ignored: true, reason: 'Payment is not captured' }, { headers: cors });
        }
        const email = String(payment.email || payment.notes?.email || '').trim().toLowerCase();
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({ ok: false, error: 'Valid buyer email missing from Razorpay payment' }, { status: 400, headers: cors });
        }
        const eventId = request.headers.get('x-razorpay-event-id') || '';
        const paymentId = String(payment.id || '');
        if (!eventId || !paymentId) {
          return Response.json({ ok: false, error: 'Razorpay event/payment ID missing' }, { status: 400, headers: cors });
        }
        const eventKey = `payment:razorpay:test:event:${eventId}`;
        const prior = await env.PRO_CODES_KV.get(eventKey);
        if (prior) return Response.json({ ok: true, test: true, duplicate: true }, { headers: cors });

        const amountPaise = Number(payment.amount || 0);
        const days = resolveRazorpayPlanDays(payment, null, amountPaise);
        const activationKey = generateRandomKey();
        await env.PRO_CODES_KV.put(`key:${activationKey}`, JSON.stringify({
          email, days, used: false, testOnly: true, createdAt: Date.now(),
          provider: 'razorpay_test', paymentId
        }));
        const emailResult = await sendProKeyEmail(env, email, activationKey, days);
        if (!emailResult.ok) {
          return Response.json({ ok: false, test: true, keyIssued: true, emailSent: false, error: 'Test key saved but email delivery failed; retry required', resendStatus: emailResult.status }, { status: 502, headers: cors });
        }
        await env.PRO_CODES_KV.put(eventKey, JSON.stringify({ paymentId, activationKey, processedAt: Date.now() }));
        return Response.json({ ok: true, test: true, keyIssued: true, emailSent: true, days }, { headers: cors });
      } catch (err) {
        return Response.json({ ok: false, test: true, error: 'Test webhook processing failed' }, { status: 500, headers: cors });
      }
    }

    // Verified Razorpay payment webhook. Gumroad is intentionally rejected until
    // its Ping is verified against Gumroad's sale API; never trust an unsigned sale payload.
    // Gumroad Ping: authenticate with URL secret, then verify sale directly with Gumroad API.
    if (url.pathname === '/api/gumroad-webhook') {
      if (request.method !== 'POST') {
        return Response.json({ ok: false, error: 'Use POST method' }, { status: 405, headers: cors });
      }
      try {
        if (!env.GUMROAD_PING_SECRET || !env.GUMROAD_ACCESS_TOKEN) {
          return Response.json({ ok: false, error: 'Gumroad credentials are not configured' }, { status: 503, headers: cors });
        }
        const supplied = url.searchParams.get('secret') || '';
        if (!constantTimeEqual(env.GUMROAD_PING_SECRET, supplied)) {
          return Response.json({ ok: false, error: 'Unauthorized' }, { status: 401, headers: cors });
        }
        if (!env.PRO_CODES_KV || !env.RESEND_API_KEY || !env.FROM_EMAIL) {
          return Response.json({ ok: false, error: 'Key or email configuration missing' }, { status: 503, headers: cors });
        }
        const raw = await request.text();
        const ping = new URLSearchParams(raw);
        const saleId = ping.get('sale_id') || '';
        if (!saleId) return Response.json({ ok: false, error: 'sale_id missing' }, { status: 400, headers: cors });
        const apiResponse = await fetch('https://api.gumroad.com/v2/sales/' + encodeURIComponent(saleId), {
          headers: { 'Authorization': 'Bearer ' + env.GUMROAD_ACCESS_TOKEN }
        });
        if (!apiResponse.ok) return Response.json({ ok: false, error: 'Gumroad sale verification failed' }, { status: 502, headers: cors });
        const verified = await apiResponse.json();
        const sale = verified?.sale;
        if (!verified?.success || !sale || String(sale.id) !== saleId) {
          return Response.json({ ok: false, error: 'Sale not found in Gumroad' }, { status: 404, headers: cors });
        }
        if (sale.refunded || sale.partially_refunded || sale.chargedback || (sale.disputed && !sale.dispute_won)) {
          return Response.json({ ok: true, ignored: true, reason: 'Sale is refunded or disputed' }, { headers: cors });
        }
        if (sale.is_test || ping.get('test') === 'true') {
          return Response.json({ ok: true, test: true, keyIssued: false }, { headers: cors });
        }
        const productId = String(sale.product_id || '');
        let days = 0;
        if (env.GUMROAD_MONTHLY_PRODUCT_ID && productId === env.GUMROAD_MONTHLY_PRODUCT_ID) days = 30;
        if (env.GUMROAD_YEARLY_PRODUCT_ID && productId === env.GUMROAD_YEARLY_PRODUCT_ID) days = 365;
        if (!days) return Response.json({ ok: false, error: 'Verified product is not mapped to a subscription plan' }, { status: 422, headers: cors });
        const email = String(sale.email || '').trim().toLowerCase();
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({ ok: false, error: 'Verified buyer email missing' }, { status: 400, headers: cors });
        }
        const eventKey = 'payment:gumroad:sale:' + saleId;
        if (await env.PRO_CODES_KV.get(eventKey)) return Response.json({ ok: true, duplicate: true }, { headers: cors });
        const activationKey = generateRandomKey();
        await env.PRO_CODES_KV.put('key:' + activationKey, JSON.stringify({
          email, days, used: false, createdAt: Date.now(), provider: 'gumroad', saleId
        }));
        const emailResult = await sendProKeyEmail(env, email, activationKey, days);
        if (!emailResult.ok) {
          return Response.json({ ok: false, keyIssued: true, emailSent: false, error: 'Key saved; email delivery failed and requires retry' }, { status: 502, headers: cors });
        }
        await env.PRO_CODES_KV.put(eventKey, JSON.stringify({ saleId, activationKey, processedAt: Date.now() }));
        return Response.json({ ok: true, keyIssued: true, emailSent: true, days }, { headers: cors });
      } catch (err) {
        return Response.json({ ok: false, error: 'Gumroad webhook processing failed' }, { status: 500, headers: cors });
      }
    }

    if (url.pathname === '/api/payment-webhook') {
      if (request.method !== 'POST') {
        return Response.json({ ok: false, error: 'Use POST method' }, { status: 405, headers: cors });
      }
      try {
        if (!env.RAZORPAY_WEBHOOK_SECRET) {
          return Response.json({ ok: false, error: 'Razorpay webhook secret is not configured' }, { status: 503, headers: cors });
        }
        if (!env.PRO_CODES_KV || !env.RESEND_API_KEY || !env.FROM_EMAIL) {
          return Response.json({ ok: false, error: 'Key or email configuration missing' }, { status: 503, headers: cors });
        }
        const rawBody = await request.text();
        const signature = request.headers.get('x-razorpay-signature') || '';
        if (!/^[a-f0-9]{64}$/i.test(signature)) {
          return Response.json({ ok: false, error: 'Invalid webhook signature' }, { status: 401, headers: cors });
        }
        const key = await crypto.subtle.importKey(
          'raw',
          new TextEncoder().encode(env.RAZORPAY_WEBHOOK_SECRET),
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign']
        );
        const digest = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(rawBody));
        const expected = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
        if (!constantTimeEqual(expected, signature.toLowerCase())) {
          return Response.json({ ok: false, error: 'Webhook signature mismatch' }, { status: 401, headers: cors });
        }

        const data = JSON.parse(rawBody || '{}');

        // Revoke the key for a successfully refunded Razorpay payment.
        // Both payment.refunded and refund.processed are handled; signature is verified above.
        if (data.event === 'payment.refunded' || data.event === 'refund.processed') {
          const payment = data?.payload?.payment?.entity;
          const refund = data?.payload?.refund?.entity;
          const paymentId = String(payment?.id || refund?.payment_id || '');
          if (!paymentId) {
            return Response.json({ ok: false, error: 'Refund payment ID missing' }, { status: 400, headers: cors });
          }
          const refundEventId = request.headers.get('x-razorpay-event-id') || '';
          if (!refundEventId) {
            return Response.json({ ok: false, error: 'Razorpay event ID missing' }, { status: 400, headers: cors });
          }
          const refundEventKey = 'payment:razorpay:refund:event:' + refundEventId;
          if (await env.PRO_CODES_KV.get(refundEventKey)) {
            return Response.json({ ok: true, duplicate: true, revoked: true }, { headers: cors });
          }
          const paymentKey = 'payment:razorpay:id:' + paymentId;
          const paymentRecord = await env.PRO_CODES_KV.get(paymentKey, 'json');
          if (!paymentRecord?.activationKey) {
            await env.PRO_CODES_KV.put(refundEventKey, JSON.stringify({ paymentId, processedAt: Date.now(), noKeyFound: true }));
            return Response.json({ ok: true, revoked: false, reason: 'No issued key found for this payment' }, { headers: cors });
          }
          const keyStorageKey = 'key:' + paymentRecord.activationKey;
          const keyRaw = await env.PRO_CODES_KV.get(keyStorageKey);
          if (keyRaw) {
            const keyRecord = JSON.parse(keyRaw);
            keyRecord.revoked = true;
            keyRecord.revokedAt = Date.now();
            keyRecord.revokeReason = 'razorpay_refund';
            await env.PRO_CODES_KV.put(keyStorageKey, JSON.stringify(keyRecord));
          }
          paymentRecord.revoked = true;
          paymentRecord.revokedAt = Date.now();
          paymentRecord.revokeReason = 'razorpay_refund';
          await env.PRO_CODES_KV.put(paymentKey, JSON.stringify(paymentRecord));
          await env.PRO_CODES_KV.put(refundEventKey, JSON.stringify({ paymentId, processedAt: Date.now(), revoked: true }));
          return Response.json({ ok: true, revoked: true, keyRevoked: true }, { headers: cors });
        }

        // Only payment.captured contains the verified payment object needed for fulfilment.
        if (data.event !== 'payment.captured') {
          return Response.json({ ok: true, ignored: true, event: data.event || 'unknown' }, { headers: cors });
        }
        const payment = data?.payload?.payment?.entity;
        if (!payment || payment.status !== 'captured' || payment.captured !== true || !payment.id) {
          return Response.json({ ok: true, ignored: true, reason: 'Payment is not captured' }, { headers: cors });
        }
        const paymentId = String(payment.id);
        const email = String(payment.email || payment.notes?.email || '').trim().toLowerCase();
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({ ok: false, error: 'Valid buyer email missing from Razorpay payment; add buyer email to payment notes or collect it in checkout' }, { status: 400, headers: cors });
        }

        const eventId = request.headers.get('x-razorpay-event-id') || '';
        if (!eventId) {
          return Response.json({ ok: false, error: 'Razorpay event ID missing' }, { status: 400, headers: cors });
        }
        const eventKey = 'payment:razorpay:event:' + eventId;
        if (await env.PRO_CODES_KV.get(eventKey)) {
          return Response.json({ ok: true, duplicate: true }, { headers: cors });
        }

        // Use one stable record per payment ID so webhook retries cannot create multiple keys.
        const paymentKey = 'payment:razorpay:id:' + paymentId;
        let paymentRecord = await env.PRO_CODES_KV.get(paymentKey, 'json');
        if (!paymentRecord) {
          const amountPaise = Number(payment.amount || 0);
          const days = resolveRazorpayPlanDays(payment, null, amountPaise);
          const activationKey = generateRandomKey();
          paymentRecord = { email, days, activationKey, paymentId, provider: 'razorpay', createdAt: Date.now() };
          await env.PRO_CODES_KV.put('key:' + activationKey, JSON.stringify({
            email, days, used: false, createdAt: paymentRecord.createdAt, provider: 'razorpay', paymentId
          }));
          await env.PRO_CODES_KV.put(paymentKey, JSON.stringify(paymentRecord));
        } else if (paymentRecord.email !== email) {
          return Response.json({ ok: false, error: 'Payment ID is already associated with a different buyer email' }, { status: 409, headers: cors });
        }

        const emailResult = await sendProKeyEmail(env, paymentRecord.email, paymentRecord.activationKey, paymentRecord.days);
        if (!emailResult.ok) {
          return Response.json({ ok: false, keyIssued: true, emailSent: false, error: 'Payment verified and key saved; email delivery failed. Razorpay retry can resend the same key.', resendStatus: emailResult.status }, { status: 502, headers: cors });
        }
        await env.PRO_CODES_KV.put(eventKey, JSON.stringify({ paymentId, processedAt: Date.now() }));
        return Response.json({ ok: true, keyIssued: true, emailSent: true, days: paymentRecord.days }, { headers: cors });
      } catch (err) {
        return Response.json({ ok: false, error: err.message || 'Razorpay webhook processing failed' }, { status: 500, headers: cors });
      }
    }

    // 2) Activate or Renew Key from Website
    if (url.pathname === '/api/activate' && request.method === 'POST') {
      try {
        if (!env.PRO_CODES_KV) {
          return Response.json(
            { ok: false, error: 'PRO_CODES_KV binding missing' },
            { status: 500, headers: cors }
          );
        }

        const { code, currentExpiresAt } = await request.json();
        const cleanKey = String(code || '').trim().toUpperCase();
        const raw = await env.PRO_CODES_KV.get(`key:${cleanKey}`);

        if (!raw) {
          return Response.json(
            { ok: false, error: 'Invalid activation key.' },
            { status: 400, headers: cors }
          );
        }

        const record = JSON.parse(raw);
        if (record.revoked) {
          return Response.json(
            { ok: false, error: 'This activation key has been revoked because the payment was refunded.' },
            { status: 400, headers: cors }
          );
        }
        if (record.testOnly) {
          return Response.json(
            { ok: false, error: 'This is a Test Mode key and cannot activate live Premium access.' },
            { status: 400, headers: cors }
          );
        }
        if (record.used) {
          return Response.json(
            { ok: false, error: 'This activation key has already been used.' },
            { status: 400, headers: cors }
          );
        }

        record.used = true;
        record.usedAt = Date.now();
        await env.PRO_CODES_KV.put(`key:${cleanKey}`, JSON.stringify(record));

        const baseTime = Math.max(Date.now(), Number(currentExpiresAt) || 0);
        const expiresAt = baseTime + record.days * 24 * 60 * 60 * 1000;

        return Response.json({
          ok: true,
          email: record.email,
          daysAdded: record.days,
          expiresAt
        }, { headers: cors });
      } catch (err) {
        return Response.json(
          { ok: false, error: err.message || 'Activation failed' },
          { status: 500, headers: cors }
        );
      }
    }

    // Serve static assets (index.html, etc.)
    return env.ASSETS
      ? env.ASSETS.fetch(request)
      : new Response('World Tool Box Pro Worker Active', { status: 200 });
  }
};

function generateRandomKey() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const buf = new Uint32Array(8);
  crypto.getRandomValues(buf);
  let part = '';
  for (let i = 0; i < 8; i++) part += chars[buf[i] % chars.length];
  return `WTB-${part.slice(0, 4)}-${part.slice(4)}`;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function resolveRazorpayPlanDays(payment, order, amountPaise) {
  const explicit = Number(payment?.notes?.days || order?.notes?.days || 0);
  if (explicit === 30 || explicit === 365) return explicit;
  const plan = String(payment?.notes?.plan || order?.notes?.plan || '').toLowerCase();
  if (plan === 'yearly' || plan === 'annual') return 365;
  if (plan === 'monthly' || plan === 'month') return 30;
  // Configure the exact monthly/yearly amounts in Razorpay notes for reliable plan selection.
  if (amountPaise >= 69900) return 365;
  if (amountPaise >= 9900) return 30;
  throw new Error('Unrecognized plan amount; set notes.plan or notes.days');
}

function resolvePlanDays(data) {
  const explicitDays = Number(data?.payload?.payment?.entity?.notes?.days || data?.days);
  if (explicitDays > 0) return explicitDays;

  const permalink = String(data?.permalink || data?.url_params?.permalink || '').toLowerCase();
  if (permalink.includes('kvwqxff')) return 365;
  if (permalink.includes('ktrfds')) return 90;
  if (permalink.includes('bqhwix')) return 30;

  const amountPaise = Number(data?.payload?.payment?.entity?.amount || 0);
  if (amountPaise >= 69900) return 365;
  if (amountPaise >= 24900) return 90;
  if (amountPaise >= 9900) return 30;

  return 30;
}

async function sendTestEmail(env, toEmail) {
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: env.FROM_EMAIL,
      to: [toEmail],
      subject: 'World Tool Box Pro - Email Test',
      html: '<p>Your World Tool Box Pro email configuration is working.</p><p>This is a test message. No payment or activation key was created.</p>'
    })
  });

  return { ok: res.ok, status: res.status };
}

async function sendProKeyEmail(env, toEmail, activationKey, days) {
  if (!env.RESEND_API_KEY || !env.FROM_EMAIL) {
    return { ok: false, status: 'missing_env' };
  }

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: env.FROM_EMAIL,
      to: [toEmail],
      subject: `Your World Tool Box Pro Key (${days} Days)`,
      html: `<p>Thank you for your payment!</p>
             <p>Your Pro Activation Key (${days} Days): <strong>${activationKey}</strong></p>
             <p>Open World Tool Box Pro, click <b>Go Pro</b>, paste this key, and activate or renew your plan.</p>`
    })
  });

  return { ok: res.ok, status: res.status };
    }
