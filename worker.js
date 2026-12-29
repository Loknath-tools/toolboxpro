const SITEMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://worldtoolboxpro.online/</loc>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>`;

const ROBOTS_TXT = `User-agent: *
Allow: /

Sitemap: https://worldtoolboxpro.online/sitemap.xml
`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Webhook-Secret, X-Razorpay-Signature'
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

    // Robots policy for search crawlers; keep sitemap on the canonical domain.
    if (url.pathname === '/robots.txt') {
      return new Response(ROBOTS_TXT, {
        status: 200,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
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

    // Admin-only test activation: creates a testOnly key and emails it.
    // Such keys are permanently rejected by /api/activate and cannot grant live Premium.
    if (url.pathname === '/api/test-activation-key') {
      if (request.method !== 'POST') {
        return Response.json({ ok: false, error: 'Use POST method' }, { status: 405, headers: cors });
      }
      if (!env.WEBHOOK_SECRET || !constantTimeEqual(request.headers.get('x-webhook-secret') || '', env.WEBHOOK_SECRET)) {
        return Response.json({ ok: false, error: 'Unauthorized' }, { status: 401, headers: cors });
      }
      if (!env.PRO_CODES_KV || !env.RESEND_API_KEY || !env.FROM_EMAIL) {
        return Response.json({ ok: false, error: 'Key or email configuration missing' }, { status: 503, headers: cors });
      }
      try {
        const body = await request.json();
        const email = String(body.email || '').trim().toLowerCase();
        const days = Number(body.days || 30);
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({ ok: false, error: 'A valid email address is required' }, { status: 400, headers: cors });
        }
        if (![30, 90, 365].includes(days)) {
          return Response.json({ ok: false, error: 'days must be 30, 90, or 365' }, { status: 400, headers: cors });
        }
        const activationKey = generateRandomKey();
        await env.PRO_CODES_KV.put('key:' + activationKey, JSON.stringify({
          email, days, used: false, testOnly: true, createdAt: Date.now(), provider: 'manual_test'
        }));
        const emailResult = await sendProKeyEmail(env, email, activationKey, days);
        return Response.json({
          ok: emailResult.ok, test: true, keyIssued: true, emailSent: emailResult.ok,
          livePremiumGranted: false, activationAllowed: false, days,
          ...(emailResult.ok ? {} : { resendStatus: emailResult.status, error: 'Test key stored but email delivery failed' })
        }, { status: emailResult.ok ? 200 : 502, headers: cors });
      } catch (err) {
        return Response.json({ ok: false, test: true, error: 'Test key creation failed' }, { status: 400, headers: cors });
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
        if (!email || email === 'void@razorpay.com' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({ ok: false, error: 'A real buyer email is required; Razorpay placeholder emails are not accepted' }, { status: 400, headers: cors });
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
        const productPermalink = String(sale.product_permalink || ping.get('product_permalink') || ping.get('short_product_id') || '').toLowerCase();
        let days = 0;
        // Prefer verified Gumroad sale permalink so custom URL slugs can map plans
        // without requiring the seller to locate opaque product IDs.
        if (productPermalink === 'bqhwix') days = 30;
        if (productPermalink === 'ktrfds') days = 90;
        if (productPermalink === 'kvwqxff') days = 365;
        // Keep product-ID environment mappings as a fallback for existing setups.
        if (!days && env.GUMROAD_MONTHLY_PRODUCT_ID && productId === env.GUMROAD_MONTHLY_PRODUCT_ID) days = 30;
        if (!days && env.GUMROAD_QUARTERLY_PRODUCT_ID && productId === env.GUMROAD_QUARTERLY_PRODUCT_ID) days = 90;
        if (!days && env.GUMROAD_YEARLY_PRODUCT_ID && productId === env.GUMROAD_YEARLY_PRODUCT_ID) days = 365;
        if (!days) return Response.json({ ok: false, error: 'Verified product is not mapped to a subscription plan' }, { status: 422, headers: cors });
        const email = String(sale.email || '').trim().toLowerCase();
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({ ok: false, error: 'Verified buyer email missing' }, { status: 400, headers: cors });
        }
        const eventKey = 'payment:gumroad:sale:' + saleId;
        const prior = await env.PRO_CODES_KV.get(eventKey, 'json');
        if (prior && (prior.email !== email || Number(prior.days) !== days)) {
          return Response.json({ ok: false, error: 'Sale record does not match the verified buyer or plan' }, { status: 409, headers: cors });
        }
        const activationKey = prior?.activationKey || generateRandomKey();
        if (!prior) {
          const paymentRecord = { saleId, email, days, activationKey, createdAt: Date.now(), emailSent: false };
          await env.PRO_CODES_KV.put(eventKey, JSON.stringify(paymentRecord));
          await env.PRO_CODES_KV.put('key:' + activationKey, JSON.stringify({
            email, days, used: false, createdAt: paymentRecord.createdAt, provider: 'gumroad', saleId
          }));
        } else if (!await env.PRO_CODES_KV.get('key:' + activationKey)) {
          await env.PRO_CODES_KV.put('key:' + activationKey, JSON.stringify({
            email, days, used: false, createdAt: prior.createdAt || Date.now(), provider: 'gumroad', saleId
          }));
        }
        const emailResult = await sendProKeyEmail(env, email, activationKey, days);
        if (!emailResult.ok) {
          return Response.json({ ok: false, keyIssued: true, emailSent: false, error: 'Key saved; webhook retry will resend the same activation key' }, { status: 502, headers: cors });
        }
        await env.PRO_CODES_KV.put(eventKey, JSON.stringify({
          ...(prior || {}), saleId, email, days, activationKey, emailSent: true, processedAt: Date.now()
        }));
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
          let accountRevoked = false;
          if (paymentRecord.accountEmail) {
            const accountKey = 'account:' + paymentRecord.accountEmail;
            const account = await env.PRO_CODES_KV.get(accountKey, 'json');
            if (account) {
              account.subscriptions = (account.subscriptions || []).map(sub =>
                sub.paymentId === paymentId ? {...sub, revoked:true, revokedAt:Date.now(), revokeReason:'razorpay_refund'} : sub
              );
              account.expiresAt = Math.max(Date.now(), ...account.subscriptions.filter(sub=>!sub.revoked).map(sub=>sub.endsAt));
              account.isPro = account.expiresAt > Date.now();
              await env.PRO_CODES_KV.put(accountKey, JSON.stringify(account));
              accountRevoked = true;
            }
          }
          await env.PRO_CODES_KV.put(refundEventKey, JSON.stringify({ paymentId, processedAt: Date.now(), revoked: true, accountRevoked }));
          return Response.json({ ok: true, revoked: true, keyRevoked: true, accountRevoked }, { headers: cors });
        }

        // Payment Link buttons use payment_link.paid; direct gateway checkouts use payment.captured.
        const isPaymentLinkPaid = data.event === 'payment_link.paid';
        if (data.event !== 'payment.captured' && !isPaymentLinkPaid) {
          return Response.json({ ok: true, ignored: true, event: data.event || 'unknown' }, { headers: cors });
        }
        const payment = data?.payload?.payment?.entity;
        const paymentLink = isPaymentLinkPaid ? data?.payload?.payment_link?.entity : null;
        if (!payment || payment.status !== 'captured' || payment.captured !== true || !payment.id ||
            (isPaymentLinkPaid && (!paymentLink || paymentLink.status !== 'paid'))) {
          return Response.json({ ok: true, ignored: true, reason: 'Payment is not fully captured or Payment Link is not paid' }, { headers: cors });
        }
        const paymentId = String(payment.id);
        const email = String(payment.email || paymentLink?.customer?.email || paymentLink?.customer_details?.email || payment.notes?.email || '').trim().toLowerCase();
        if (!email || email === 'void@razorpay.com' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({ ok: false, error: 'A real buyer email is required; Razorpay placeholder emails are not accepted' }, { status: 400, headers: cors });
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

    // Account APIs: server-authoritative subscription state.
    if (url.pathname === '/api/signup' && request.method === 'POST') {
      try {
        const { name, email, password } = await request.json();
        const cleanEmail = String(email || '').trim().toLowerCase();
        if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) || String(password || '').length < 8) {
          return Response.json({ ok:false, error:'Enter a valid email and password of at least 8 characters.' }, {status:400,headers:cors});
        }
        const accountKey = 'account:' + cleanEmail;
        if (await env.PRO_CODES_KV.get(accountKey)) return Response.json({ok:false,error:'Account already exists. Please log in.'},{status:409,headers:cors});
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const passwordHash = await hashPassword(password, salt);
        const user = { name:String(name).trim().slice(0,80), email:cleanEmail, salt:bytesToHex(salt), passwordHash, authVersion:0, subscriptions:[], createdAt:Date.now() };
        const token = await createAccountToken(env, cleanEmail);
        await env.PRO_CODES_KV.put(accountKey, JSON.stringify(user));
        return Response.json({ok:true,token,user:publicAccount(user)},{headers:cors});
      } catch (err) {
        return Response.json({ok:false,error:'Signup server error: ' + String(err && err.message || 'unknown').slice(0,180)},{status:500,headers:cors});
      }
    }

    if (url.pathname === '/api/login' && request.method === 'POST') {
      try {
        const { email, password } = await request.json();
        const cleanEmail = String(email || '').trim().toLowerCase();
        const user = await env.PRO_CODES_KV.get('account:' + cleanEmail, 'json');
        if (!user || !await verifyPassword(password || '', user)) return Response.json({ok:false,error:'Invalid email or password.'},{status:401,headers:cors});
        const token = await createAccountToken(env, cleanEmail);
        return Response.json({ok:true,token,user:publicAccount(user)},{headers:cors});
      } catch (_) { return Response.json({ok:false,error:'Login failed.'},{status:500,headers:cors}); }
    }

    // Password reset: short-lived, single-use email OTP with per-account throttling.
    if (url.pathname === '/api/forgot-password' && request.method === 'POST') {
      try {
        if (!env.PRO_CODES_KV || !env.RESEND_API_KEY || !env.FROM_EMAIL || !env.WEBHOOK_SECRET) {
          return Response.json({ok:false,error:'Password reset is temporarily unavailable. Please try again later.'},{status:503,headers:cors});
        }
        const body = await request.json();
        const email = String(body.email || '').trim().toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({ok:false,error:'Enter a valid email address.'},{status:400,headers:cors});
        }
        const generic = {ok:true,message:'If an account exists for this email, a reset code will be sent shortly.'};
        const user = await env.PRO_CODES_KV.get('account:' + email, 'json');
        if (!user) return Response.json(generic,{headers:cors});
        const rateKey = 'password-reset-rate:' + email;
        if (await env.PRO_CODES_KV.get(rateKey)) return Response.json(generic,{headers:cors});
        const random = new Uint32Array(1);
        crypto.getRandomValues(random);
        const otp = String(random[0] % 1000000).padStart(6,'0');
        const digest = await crypto.subtle.digest('SHA-256',new TextEncoder().encode(email + ':' + otp + ':' + env.WEBHOOK_SECRET));
        const otpHash = bytesToHex(new Uint8Array(digest));
        await env.PRO_CODES_KV.put('password-reset:' + email,JSON.stringify({otpHash,createdAt:Date.now(),attempts:0}),{expirationTtl:600});
        await env.PRO_CODES_KV.put(rateKey,'1',{expirationTtl:60});
        const mail = await fetch('https://api.resend.com/emails',{
          method:'POST',
          headers:{'Authorization':'Bearer ' + env.RESEND_API_KEY,'Content-Type':'application/json'},
          body:JSON.stringify({
            from:env.FROM_EMAIL,
            to:[email],
            subject:'Your World Tool Box Pro password reset code',
            text:'Your password reset code is ' + otp + '. It expires in 10 minutes and can be used once. If you did not request this, ignore this email.'
          })
        });
        if (!mail.ok) {
          await env.PRO_CODES_KV.delete('password-reset:' + email);
          return Response.json({ok:false,error:'Could not send the reset email. Please try again later.'},{status:502,headers:cors});
        }
        return Response.json(generic,{headers:cors});
      } catch (_) {
        return Response.json({ok:false,error:'Password reset request failed. Please try again.'},{status:500,headers:cors});
      }
    }

    if (url.pathname === '/api/reset-password' && request.method === 'POST') {
      try {
        if (!env.PRO_CODES_KV || !env.WEBHOOK_SECRET) return Response.json({ok:false,error:'Password reset is temporarily unavailable.'},{status:503,headers:cors});
        const body = await request.json();
        const email = String(body.email || '').trim().toLowerCase();
        const otp = String(body.otp || '').trim();
        const newPassword = String(body.newPassword || '');
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(otp) || newPassword.length < 8) {
          return Response.json({ok:false,error:'Enter a valid email, 6-digit code, and a password of at least 8 characters.'},{status:400,headers:cors});
        }
        const resetKey = 'password-reset:' + email;
        const reset = await env.PRO_CODES_KV.get(resetKey,'json');
        if (!reset || Date.now() - reset.createdAt > 600000) {
          return Response.json({ok:false,error:'The code is invalid or expired. Request a new code.'},{status:400,headers:cors});
        }
        if (Number(reset.attempts || 0) >= 5) {
          await env.PRO_CODES_KV.delete(resetKey);
          return Response.json({ok:false,error:'Too many incorrect attempts. Request a new code.'},{status:429,headers:cors});
        }
        const digest = await crypto.subtle.digest('SHA-256',new TextEncoder().encode(email + ':' + otp + ':' + env.WEBHOOK_SECRET));
        const suppliedHash = bytesToHex(new Uint8Array(digest));
        if (!constantTimeEqual(suppliedHash,reset.otpHash)) {
          reset.attempts = Number(reset.attempts || 0) + 1;
          await env.PRO_CODES_KV.put(resetKey,JSON.stringify(reset),{expirationTtl:Math.max(1,Math.ceil((600000-(Date.now()-reset.createdAt))/1000))});
          return Response.json({ok:false,error:'The code is incorrect or expired.'},{status:400,headers:cors});
        }
        const accountKey = 'account:' + email;
        const user = await env.PRO_CODES_KV.get(accountKey,'json');
        if (!user) {
          await env.PRO_CODES_KV.delete(resetKey);
          return Response.json({ok:false,error:'Account not found. Please sign up first.'},{status:404,headers:cors});
        }
        const salt = crypto.getRandomValues(new Uint8Array(16));
        user.salt = bytesToHex(salt);
        user.passwordHash = await hashPassword(newPassword,salt);
        user.authVersion = Number(user.authVersion || 0) + 1;
        user.passwordChangedAt = Date.now();
        await env.PRO_CODES_KV.put(accountKey,JSON.stringify(user));
        await env.PRO_CODES_KV.delete(resetKey);
        await env.PRO_CODES_KV.delete('password-reset-rate:' + email);
        return Response.json({ok:true,message:'Password updated. Please log in with your new password.'},{headers:cors});
      } catch (_) {
        return Response.json({ok:false,error:'Password update failed. Please request a new code and try again.'},{status:500,headers:cors});
      }
    }

    if (url.pathname === '/api/me' && request.method === 'GET') {
      const email = await accountEmailFromRequest(request, env);
      if (!email) return Response.json({ok:false,error:'Please log in again.'},{status:401,headers:cors});
      const user = await env.PRO_CODES_KV.get('account:' + email, 'json');
      if (!user) return Response.json({ok:false,error:'Account not found.'},{status:404,headers:cors});
      return Response.json({ok:true,user:publicAccount(user)},{headers:cors});
    }

    // Activate a one-time key against the logged-in account; expiry is server authoritative.
    if (url.pathname === '/api/activate' && request.method === 'POST') {
      try {
        if (!env.PRO_CODES_KV) return Response.json({ok:false,error:'PRO_CODES_KV binding missing'},{status:500,headers:cors});
        const email = await accountEmailFromRequest(request, env);
        if (!email) return Response.json({ok:false,error:'Please log in before activating a key.'},{status:401,headers:cors});
        const userKey = 'account:' + email;
        const user = await env.PRO_CODES_KV.get(userKey, 'json');
        if (!user) return Response.json({ok:false,error:'Account not found.'},{status:404,headers:cors});
        const { code } = await request.json();
        const cleanKey = String(code || '').trim().toUpperCase();
        const keyStorage = 'key:' + cleanKey;
        const raw = await env.PRO_CODES_KV.get(keyStorage);
        if (!raw) return Response.json({ok:false,error:'Invalid activation key.'},{status:400,headers:cors});
        const record = JSON.parse(raw);
        if (record.revoked) return Response.json({ok:false,error:'This activation key has been revoked because the payment was refunded.'},{status:400,headers:cors});
        if (record.testOnly) return Response.json({ok:false,error:'Test Mode keys cannot activate live Premium.'},{status:400,headers:cors});
        if (record.used) return Response.json({ok:false,error:'This activation key has already been used.'},{status:400,headers:cors});
        if (String(record.email || '').toLowerCase() !== email) return Response.json({ok:false,error:'This key belongs to a different email address. Log in with the purchaser email.'},{status:403,headers:cors});
        const now = Date.now();
        const subscriptions = Array.isArray(user.subscriptions) ? user.subscriptions : [];
        const activeEnds = subscriptions.filter(x=>!x.revoked && x.endsAt>now).map(x=>x.endsAt);
        const startsAt = Math.max(now, ...activeEnds);
        const endsAt = startsAt + Number(record.days) * 86400000;
        record.used = true; record.usedAt = now; record.accountEmail = email; record.subscriptionStart = startsAt; record.subscriptionEnd = endsAt;
        user.subscriptions = subscriptions.concat([{paymentId:record.paymentId || record.saleId || cleanKey, key:cleanKey, startsAt, endsAt, revoked:false, provider:record.provider || 'manual'}]);
        user.expiresAt = Math.max(now, ...user.subscriptions.filter(x=>!x.revoked).map(x=>x.endsAt));
        user.isPro = user.expiresAt > now;
        user.lastActivatedAt = now;
        await env.PRO_CODES_KV.put(keyStorage, JSON.stringify(record));
        await env.PRO_CODES_KV.put(userKey, JSON.stringify(user));
        if (record.paymentId && record.provider === 'razorpay') {
          const pk='payment:razorpay:id:'+record.paymentId;
          const pr=await env.PRO_CODES_KV.get(pk,'json');
          if(pr){pr.accountEmail=email;pr.activationKey=cleanKey;await env.PRO_CODES_KV.put(pk,JSON.stringify(pr));}
        }
        return Response.json({ok:true,user:publicAccount(user),daysAdded:record.days,expiresAt:user.expiresAt},{headers:cors});
      } catch (_) { return Response.json({ok:false,error:'Activation failed.'},{status:500,headers:cors}); }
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
  if (explicit === 30 || explicit === 90 || explicit === 365) return explicit;
  const plan = String(payment?.notes?.plan || order?.notes?.plan || '').toLowerCase();
  if (plan === 'yearly' || plan === 'annual') return 365;
  if (plan === 'quarterly' || plan === 'quarter') return 90;
  if (plan === 'monthly' || plan === 'month') return 30;
  // Match exact configured Razorpay payment-link amounts (in paise).
  if (amountPaise === 69900) return 365;
  if (amountPaise === 24900) return 90;
  if (amountPaise === 9900) return 30;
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

async function hashPassword(password, saltBytes) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(password)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name:'PBKDF2',salt:saltBytes,iterations:100000,hash:'SHA-256'},key,256);
  return bytesToHex(new Uint8Array(bits));
}
function bytesToHex(bytes) { return [...bytes].map(b=>b.toString(16).padStart(2,'0')).join(''); }
async function verifyPassword(password, user) {
  try { return constantTimeEqual(await hashPassword(password, hexToBytes(user.salt)), user.passwordHash); } catch (_) { return false; }
}
function hexToBytes(hex) { return new Uint8Array((hex.match(/.{1,2}/g)||[]).map(x=>parseInt(x,16))); }
async function createAccountToken(env,email) {
  if(!env.WEBHOOK_SECRET) throw new Error('Auth signing secret missing');
  const account=await env.PRO_CODES_KV.get('account:'+email,'json');
  const payload=btoa(JSON.stringify({sub:email,v:Number(account?.authVersion||0),exp:Date.now()+30*86400000})).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
  const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(env.WEBHOOK_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const sig=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(payload));
  return payload+'.'+bytesToHex(new Uint8Array(sig));
}
async function accountEmailFromRequest(request,env) {
  try {
    const token=(request.headers.get('authorization')||'').replace(/^Bearer\s+/i,'');
    const [payload,signature]=token.split('.');
    if(!payload||!signature||!env.WEBHOOK_SECRET) return '';
    const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(env.WEBHOOK_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const sig=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(payload));
    if(!constantTimeEqual(bytesToHex(new Uint8Array(sig)),signature)) return '';
    const decoded=JSON.parse(atob(payload.replace(/-/g,'+').replace(/_/g,'/')));
    if (decoded.exp <= Date.now()) return '';
    const email=String(decoded.sub||'').toLowerCase();
    const user=await env.PRO_CODES_KV.get('account:'+email,'json');
    return user && Number(decoded.v||0)===Number(user.authVersion||0) ? email : '';
  } catch (_) { return ''; }
}
function publicAccount(user) {
  const expiresAt=Math.max(Date.now(),...(user.subscriptions||[]).filter(x=>!x.revoked).map(x=>x.endsAt));
  return {name:user.name,email:user.email,isPro:expiresAt>Date.now(),expiresAt,lastActivatedAt:user.lastActivatedAt||0};
}

