// FreeWebsiteBuilder OTP API (Cloudflare Worker + KV)
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "content-type",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
  "Content-Type": "application/json",
};
function json(body, status = 200) { return new Response(JSON.stringify(body), { status: status, headers: CORS }); }
function rnd(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return Array.from(a).map(b => b.toString(16).padStart(2, "0")).join(""); }
function digits(n) { const a = new Uint32Array(n); crypto.getRandomValues(a); return Array.from(a).map(x => String(x % 10)).join(""); }
function emailOk(v) { return /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/.test(v || ""); }
function mobOk(v) { return /^[6-9][0-9]{9}$/.test(v || ""); }

async function sendOtpMail(env, to, name, code) {
  const html = "<div style='font-family:Arial,sans-serif;max-width:520px;margin:auto;padding:24px;border:1px solid #eee;border-radius:12px'>"
    + "<h2 style='margin:0 0 8px;color:#6d28d9'>FreeWebsiteBuilder</h2>"
    + "<p style='font-size:15px;color:#333'>Dear " + esc(name) + ",</p>"
    + "<p style='font-size:15px;color:#333'>Aapka login code ye hai:</p>"
    + "<div style='font-size:34px;font-weight:700;letter-spacing:10px;color:#111;background:#f5f3ff;padding:14px 10px;border-radius:10px;text-align:center;margin:14px 0'>" + code + "</div>"
    + "<p style='font-size:13px;color:#777'>Ye code 10 minute me khatam ho jayega. Agar aapne ye code nahi manga tha to is email ko dhyan me na lein.</p>"
    + "<p style='font-size:13px;color:#777'>Divyansh Singh &middot; DS Tech Studio</p></div>";
  const res = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": env.BREVO_API_KEY, "content-type": "application/json", "accept": "application/json" },
    body: JSON.stringify({
      sender: { name: env.SENDER_NAME || "Divyansh Singh", email: env.SENDER_EMAIL },
      to: [{ email: to }],
      subject: "Your FreeWebsiteBuilder login code: " + code,
      htmlContent: html,
    }),
  });
  return res;
}
function esc(s) { return String(s || "").replace(/[<>&"]/g, c => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c])); }

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { headers: CORS });
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/") return json({ ok: true, service: "freewebsitebuilder-otp" });

    let body = {};
    if (request.method === "POST") {
      try { body = await request.json(); } catch (e) { return json({ ok: false, detail: "Bad request" }, 400); }
    }

    if (url.pathname === "/api/otp/request" && request.method === "POST") {
      const name = String(body.name || "").trim();
      const mobile = String(body.mobile || "").trim();
      const email = String(body.email || "").trim().toLowerCase();
      if (name.length < 2) return json({ ok: false, detail: "Naam likhna zaroori hai" }, 400);
      if (!mobOk(mobile)) return json({ ok: false, detail: "10 digit ka sahi mobile number daalein" }, 400);
      if (!emailOk(email)) return json({ ok: false, detail: "Sahi Gmail / email address daalein" }, 400);
      if (!env.BREVO_API_KEY || !env.SENDER_EMAIL) return json({ ok: false, detail: "Email service ready nahi hai, thodi der baad try karein" }, 503);
      const last = await env.OTP.get("last:" + email);
      if (last) {
        const ago = Date.now() - Number(last);
        if (ago < 60000) return json({ ok: false, detail: "Naya code " + Math.ceil((60000 - ago) / 1000) + " second baad mangwayein" }, 429);
      }
      const code = digits(6);
      const rec = { code: code, name: name, mobile: mobile, email: email, t: Date.now() };
      await env.OTP.put("code:" + email, JSON.stringify(rec), { expirationTtl: 600 });
      await env.OTP.put("last:" + email, String(Date.now()), { expirationTtl: 70 });
      const r = await sendOtpMail(env, email, name, code);
      if (!r.ok) {
        let d = ""; try { d = JSON.stringify(await r.json()).slice(0, 300); } catch (e) { }
        await env.OTP.delete("code:" + email);
        return json({ ok: false, detail: "Email nahi bhej paye (" + r.status + ")", brevo: d }, 502);
      }
      await env.OTP.put("users:" + email, JSON.stringify({ name: name, mobile: mobile, email: email, t: Date.now() }), { expirationTtl: 2592000 });
      return json({ ok: true });
    }

    if (url.pathname === "/api/otp/verify" && request.method === "POST") {
      const email = String(body.email || "").trim().toLowerCase();
      const code = String(body.code || "").trim();
      if (!emailOk(email) || !/^[0-9]{6}$/.test(code)) return json({ ok: false, detail: "Sahi email aur 6 digit code daalein" }, 400);
      const raw = await env.OTP.get("code:" + email);
      if (!raw) return json({ ok: false, detail: "Code expire ho gaya ya nahi mila, dobara mangwa lein" }, 400);
      const rec = JSON.parse(raw);
      if (rec.code !== code) return json({ ok: false, detail: "Code galat hai, dobara check karein" }, 400);
      await env.OTP.delete("code:" + email);
      const token = rnd(24);
      await env.OTP.put("token:" + token, JSON.stringify({ email: email, name: rec.name }), { expirationTtl: 2592000 });
      return json({ ok: true, token: token, name: rec.name, email: email });
    }

    if (url.pathname === "/api/otp/verify-admin" && request.method === "POST") {
      const pw = String(body.password || "");
      if (!env.ADMIN_PASSWORD || pw !== env.ADMIN_PASSWORD) return json({ ok: false, detail: "Ghalat password" }, 401);
      const token = rnd(24);
      await env.OTP.put("admin:" + token, "1", { expirationTtl: 7200 });
      return json({ ok: true, token: token });
    }

    if (url.pathname === "/api/otp/list-users" && request.method === "GET") {
      const tok = (request.headers.get("authorization") || "").replace("Bearer ", "");
      const okAdm = await env.OTP.get("admin:" + tok);
      if (!okAdm) return json({ ok: false, detail: "Unauthorized" }, 401);
      const out = [];
      let cur = undefined;
      while (true) {
        const page = await env.OTP.list({ prefix: "users:", cursor: cur });
        for (const k of page.keys) { const v = await env.OTP.get(k.name); if (v) out.push(JSON.parse(v)); }
        if (page.list_complete || !page.cursor) break; cur = page.cursor;
      }
      return json({ ok: true, users: out });
    }

    return json({ ok: false, detail: "Not found" }, 404);
  },
};
