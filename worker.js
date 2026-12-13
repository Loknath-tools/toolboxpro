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

    // DEBUG ENDPOINT: ব্রাউজারে এটি খুললে সর্বশেষ পেমেন্ট ও এরর লগ দেখা যাবে
    if (url.pathname === '/api/debug-last' && request.method === 'GET') {
      if (!env.PRO_CODES_KV) {
        return Response.json({ error: 'PRO_CODES_KV missing' }, { headers: cors });
      }
      const lastLog = await env.PRO_CODES_KV.get('DEBUG_LAST_WEBHOOK');
      return new Response(lastLog || 'No webhook hit recorded yet!', {
        headers: { 'Content-Type': 'application/json', ...cors }
      });
    }

    // 1) Payment Webhook (Razorpay & Gumroad)
    if (url.pathname === '/api/payment-webhook') {
      if (request.method !== 'POST') {
        return Response.json(
          { ok: false, error: 'Use POST method for payment webhook' },
          { status: 405, headers: cors }
        );
      }

      let rawBody = '';
      try {
        rawBody = await request.text();
        let data = {};
        const contentType = request.headers.get('content-type') || '';

        if (contentType.includes('application/x-www-form-urlencoded')) {
          const params = new URLSearchParams(rawBody);
          for (const [k, v] of params.entries()) data[k] = v;
        } else {
          data = JSON.parse(rawBody || '{}');
        }

        let email =
          data?.payload?.payment?.entity?.notes?.email ||
          data?.payload?.payment?.entity?.email ||
          data?.email ||
          data?.buyer_email ||
          '';

        // Razorpay Test Mode-এ void@razorpay.com এলে আপনার নিজের ইমেইলে পাঠাবে
        if (String(email).trim().toLowerCase() === 'void@razorpay.com') {
          email = 'lokusdas581@gmail.com';
        }

        const days = resolvePlanDays(data);

        if (!email) {
          const errLog = { time: new Date().toISOString(), step: 'email_missing', receivedData: data };
          if (env.PRO_CODES_KV) await env.PRO_CODES_KV.put('DEBUG_LAST_WEBHOOK', JSON.stringify(errLog, null, 2));
          return Response.json({ ok: false, error: 'Buyer email missing' }, { status: 400, headers: cors });
        }

        if (!env.PRO_CODES_KV) {
          return Response.json({ ok: false, error: 'PRO_CODES_KV binding missing' }, { status: 500, headers: cors });
        }

        const activationKey = generateRandomKey();
        await env.PRO_CODES_KV.put(`key:${activationKey}`, JSON.stringify({
          email: String(email).trim().toLowerCase(),
          days,
          used: false,
          createdAt: Date.now()
        }));

        const emailResult = await sendProKeyEmail(env, String(email).trim(), activationKey, days);

        const debugInfo = {
          time: new Date().toISOString(),
          email: String(email).trim(),
          generatedKey: activationKey,
          days,
          resendOk: emailResult.ok,
          resendStatus: emailResult.status,
          resendErrorOrResponse: emailResult.body
        };
        await env.PRO_CODES_KV.put('DEBUG_LAST_WEBHOOK', JSON.stringify(debugInfo, null, 2));

        return Response.json(
          { ok: true, sent: emailResult.ok, resendStatus: emailResult.status, days },
          { headers: cors }
        );
      } catch (err) {
        if (env.PRO_CODES_KV) {
          await env.PRO_CODES_KV.put('DEBUG_LAST_WEBHOOK', JSON.stringify({
            time: new Date().toISOString(),
            step: 'catch_error',
            error: err.message,
            rawBody
          }, null, 2));
        }
        return Response.json(
          { ok: false, error: err.message || 'Webhook processing failed' },
          { status: 500, headers: cors }
        );
      }
    }

    // 2) Activate or Renew Key from Website
    if (url.pathname === '/api/activate' && request.method === 'POST') {
      try {
        if (!env.PRO_CODES_KV) {
          return Response.json({ ok: false, error: 'PRO_CODES_KV binding missing' }, { status: 500, headers: cors });
        }

        const { code, currentExpiresAt } = await request.json();
        const cleanKey = String(code || '').trim().toUpperCase();
        const raw = await env.PRO_CODES_KV.get(`key:${cleanKey}`);

        if (!raw) {
          return Response.json({ ok: false, error: 'Invalid activation key.' }, { status: 400, headers: cors });
        }

        const record = JSON.parse(raw);
        if (record.used) {
          return Response.json({ ok: false, error: 'This activation key has already been used.' }, { status: 400, headers: cors });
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
        return Response.json({ ok: false, error: err.message || 'Activation failed' }, { status: 500, headers: cors });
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

async function sendProKeyEmail(env, toEmail, activationKey, days) {
  if (!env.RESEND_API_KEY || !env.FROM_EMAIL) {
    return { ok: false, status: 'missing_env', body: 'RESEND_API_KEY or FROM_EMAIL is missing in Worker settings' };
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

  const text = await res.text();
  return { ok: res.ok, status: res.status, body: text };
  }
