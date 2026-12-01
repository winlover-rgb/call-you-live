// -*- coding: utf-8 -*-
/**
 * =====================================================================
 *  «Call You» — خدمة الترحيل الحي (Live Push-to-Talk Relay)
 *  Cloudflare Workers + Durable Objects — نسخة منقولة من نسخة Deno
 * =====================================================================
 *  فكرة الخدمة: قناة واحدة حية — مستخدم واحد يتكلم في كل لحظة
 *  (half-duplex)، وصوته (PCM خام) يُرحَّل فوراً لبقية المتصلين.
 *
 *  هذه نسخة Cloudflare من الخدمة الأصلية المكتوبة لـ Deno Deploy
 *  (~/workspace/call-you/live/main.ts). البروتوكول على السلك
 *  (wire protocol) مطابق تماماً للنسخة الأصلية: نفس المسارات،
 *  نفس أكواد الإغلاق، نفس رسائل JSON، ونفس منطق الأرضية (floor).
 *
 *  لماذا Durable Object واحد باسم "general"؟
 *  نسخة Deno كانت تستخدم BroadcastChannel لربط عدة isolates ببعضها.
 *  هنا غرفة واحدة فقط (قناة واحدة)، لذلك Durable Object واحد
 *  بالاسم الثابت "general" يجمع كل المتصلين في مكان واحد،
 *  وهو ما يستبدل الـ BroadcastChannel fan-out بالكامل:
 *  كل المقابس الحية موجودة داخل هذا الكائن الواحد.
 *
 *  متغير البيئة الوحيد: DATABASE_URL
 *    - رابط اتصال Neon (يُفضَّل بشدة أن يكون الـ pooled connection
 *      string، أي المضيف الذي يحتوي "-pooler").
 *    - لا تضعه في wrangler.toml أبداً — يُدخَل كـ Secret من لوحة
 *      تحكم Cloudflare أو بالأمر: wrangler secret put DATABASE_URL
 *
 *  التحقق من الرمز: مثل الأصل تماماً — sha256(token) بصيغة hex
 *  صغيرة الأحرف يُقارن مع cu_sessions.token_hash، مع جلسة غير
 *  منتهية ومستخدم نشط (is_active = true).
 * =====================================================================
 */

// -------------------------------------------------------------------
// الإعدادات
// -------------------------------------------------------------------
const FLOOR_TIMEOUT_MS = 60_000; // تحرير تلقائي للأرضية بعد 60 ثانية
const FLOOR_KEY = "floor"; // مفتاح حالة الأرضية داخل Durable Object storage

// -------------------------------------------------------------------
// sha256 بصيغة hex (أحرف صغيرة) — نفس تجزئة نسخة Deno
// -------------------------------------------------------------------
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// -------------------------------------------------------------------
// عميل Neon عبر HTTP — بديل اتصال PostgreSQL الخام
// -------------------------------------------------------------------
/**
 * Workers cannot open raw TCP sockets to Postgres, so we cannot use
 * a classic pg Pool here (that is what the Deno version did).
 * Instead we use Neon's serverless HTTP query endpoint — this is
 * the same wire protocol the official @neondatabase/serverless
 * driver uses, written out by hand so this file stays dependency-free:
 *
 *   - Parse DATABASE_URL with `new URL(...)`; only the host is
 *     needed to build the endpoint: POST https://<host>/sql
 *   - The full connection string travels in the
 *     "Neon-Connection-String" header (over HTTPS, never in a URL).
 *   - The JSON body is { query, params } with $1, $2, ... placeholders.
 *   - The JSON response looks like { rows: [ {...}, ... ], ... }
 *     and we return just `rows`.
 *
 * DATABASE_URL should be the POOLED Neon connection string (the
 * host containing "-pooler"): the pooler is built for many short,
 * stateless HTTP queries like these, one per token validation.
 */
async function neonQuery(env, query, params) {
  const connectionString = env.DATABASE_URL ?? "";
  if (!connectionString) {
    throw new Error("DATABASE_URL is not set");
  }
  const u = new URL(connectionString);
  const endpoint = `https://${u.host}/sql`;

  const init = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Neon-Connection-String": connectionString,
    },
    body: JSON.stringify({ query, params }),
  };
  // مهلة 10 ثوانٍ للاستعلام إن كانت متاحة في بيئة التشغيل
  if (typeof AbortSignal !== "undefined" && AbortSignal.timeout) {
    init.signal = AbortSignal.timeout(10000);
  }

  const res = await fetch(endpoint, init);
  if (!res.ok) {
    throw new Error(`Neon HTTP query failed: HTTP ${res.status}`);
  }
  const data = await res.json();
  return data.rows ?? [];
}

// -------------------------------------------------------------------
// التحقق من رمز الجلسة — sha256(token) مقابل cu_sessions + مستخدم نشط
// (نفس استعلام SQL في نسخة Deno حرفياً)
// -------------------------------------------------------------------
async function validateToken(env, token) {
  if (!token) return null;
  const hash = await sha256Hex(token);
  const rows = await neonQuery(
    env,
    `SELECT u.username, u.display_name
       FROM cu_sessions s
       JOIN cu_users u ON u.id = s.user_id
      WHERE s.token_hash = $1
        AND s.expires_at > now()
        AND u.is_active = true`,
    [hash],
  );
  if (!rows || rows.length === 0) return null;
  const row = rows[0];
  return {
    username: row.username,
    display_name: row.display_name ?? row.username,
  };
}

// ===================================================================
// نقطة الدخول الرئيسية للـ Worker — توجيه بسيط حسب المسار
// ===================================================================
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/") {
      return new Response(JSON.stringify({ ok: true, app: "call-you-live" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.pathname === "/ws") {
      const upgrade = request.headers.get("Upgrade") ?? "";
      if (upgrade.toLowerCase() !== "websocket") {
        return new Response("expected websocket upgrade", { status: 426 });
      }
      // كل المتصلين يذهبون إلى غرفة Durable Object واحدة: "general"
      const room = env.ROOM.get(env.ROOM.idFromName("general"));
      return room.fetch(request);
    }

    return new Response("not found", { status: 404 });
  },
};

// ===================================================================
// الغرفة — Durable Object واحد لكل المتصلين
// تستخدم WebSocket Hibernation API حتى تنام الغرفة وهي فارغة/خاملة
// وتستيقظ عند وصول رسالة، دون فقدان المقابس المتصلة.
// لذلك لا توجد حالة مهمة في الذاكرة: الأعضاء يُشتقّون من
// ctx.getWebSockets() + المرفقات (attachments)، وحالة الأرضية
// محفوظة في ctx.storage تحت المفتاح "floor".
// ===================================================================
export class Room {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  // ---------------------------------------------------------------
  // قبول اتصال WebSocket جديد
  // ملحوظة: التحقق من الرمز يحدث *بعد* قبول المقبس (مثل الأصل)،
  // حتى يرى العميل كود الإغلاق 4401 عند فشل التحقق.
  // ---------------------------------------------------------------
  async fetch(request) {
    const url = new URL(request.url);
    const token = url.searchParams.get("token") ?? "";

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    this.ctx.acceptWebSocket(server);
    const id = crypto.randomUUID();
    server.serializeAttachment({ id, pending: true });

    // التحقق يجري في الخلفية؛ المقبس مقبول بالفعل من وجهة نظر العميل
    this.ctx.waitUntil(this.validateAndRegister(server, id, token));

    return new Response(null, { status: 101, webSocket: client });
  }

  // ---------------------------------------------------------------
  // التحقق من الرمز ثم تسجيل العضو وإعلان انضمامه
  // ---------------------------------------------------------------
  async validateAndRegister(ws, id, token) {
    let user = null;
    try {
      user = await validateToken(this.env, token);
    } catch (err) {
      console.error("token validation failed:", err);
      user = null;
    }

    // إن أُغلق المقبس أثناء التحقق فلا نفعل شيئاً (best effort)
    try {
      if (ws.readyState !== undefined && ws.readyState !== 1) return;
    } catch { /* تجاهل — سنحاول الإكمال أدناه بحذر */ }

    if (!user) {
      try {
        ws.close(4401, "invalid, expired or inactive session");
      } catch { /* أُغلق بالفعل */ }
      return;
    }

    try {
      ws.serializeAttachment({
        id,
        username: user.username,
        display_name: user.display_name,
      });
    } catch {
      return; // المقبس اختفى أثناء التحقق
    }

    // قائمة الأعضاء الحاليين للوافد الجديد (تشمل نفسه — مرفقه حُدِّث للتو)
    this.sendJson(ws, {
      type: "members",
      members: this.memberList(),
    });
    // إعلان انضمامه للآخرين فقط
    this.broadcast(
      {
        type: "join",
        username: user.username,
        display_name: user.display_name,
      },
      ws,
    );
  }

  // ---------------------------------------------------------------
  // مساعدات: الأعضاء والمقابس المُتحقَّق منها والبثّ
  // ---------------------------------------------------------------

  // قراءة مرفق مقبس بأمان — null عند أي خطأ
  attachmentOf(ws) {
    try {
      return ws.deserializeAttachment();
    } catch {
      return null;
    }
  }

  // المقابس المُتحقَّق منها فقط (لها username في المرفق)
  validatedSockets() {
    const out = [];
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.attachmentOf(ws);
      if (att && att.username) out.push({ ws, att });
    }
    return out;
  }

  // قائمة الأعضاء بصيغة البروتوكول: [{username, display_name}, ...]
  memberList() {
    return this.validatedSockets().map(({ att }) => ({
      username: att.username,
      display_name: att.display_name ?? att.username,
    }));
  }

  // إرسال JSON لمقبس واحد (مع تجاهل المقابس الميتة)
  sendJson(ws, msg) {
    try {
      ws.send(JSON.stringify(msg));
    } catch { /* مقبس ميت — سيُنظَّف عند close/error */ }
  }

  // بثّ JSON لكل العملاء المُتحقَّق منهم (باستثناء مقبس اختياري)
  broadcast(msg, excludeWs) {
    for (const { ws } of this.validatedSockets()) {
      if (excludeWs && ws === excludeWs) continue;
      this.sendJson(ws, msg);
    }
  }

  // بثّ صوت PCM لكل العملاء المُتحقَّق منهم عدا المرسل — بلا أي تعديل
  broadcastAudio(senderWs, data) {
    for (const { ws } of this.validatedSockets()) {
      if (ws === senderWs) continue;
      try {
        ws.send(data);
      } catch { /* مقبس ميت */ }
    }
  }

  // ---------------------------------------------------------------
  // منطق الأرضية (Floor Control) — متكلم واحد فقط
  // الحالة محفوظة في storage: {holderId, username, display_name, deadline}
  // ---------------------------------------------------------------

  async getFloor() {
    try {
      return (await this.ctx.storage.get(FLOOR_KEY)) ?? null;
    } catch {
      return null;
    }
  }

  async grantFloor(ws, att) {
    const deadline = Date.now() + FLOOR_TIMEOUT_MS;
    await this.ctx.storage.put(FLOOR_KEY, {
      holderId: att.id,
      username: att.username,
      display_name: att.display_name ?? att.username,
      deadline,
    });
    await this.ctx.storage.setAlarm(deadline);
    this.sendJson(ws, { type: "floor_granted" });
    // "talking" تصل للجميع بمن فيهم المتكلم نفسه (مثل الأصل)
    this.broadcast({
      type: "talking",
      username: att.username,
      display_name: att.display_name ?? att.username,
    });
  }

  async clearFloor() {
    await this.ctx.storage.delete(FLOOR_KEY);
    try {
      await this.ctx.storage.deleteAlarm();
    } catch { /* لا إنذار قائم */ }
  }

  async releaseFloor() {
    await this.clearFloor();
    // "floor_free" تصل للجميع بمن فيهم من حرّر الأرضية (مثل الأصل)
    this.broadcast({ type: "floor_free" });
  }

  // مهلة الأمان: 60 ثانية كلام متواصل كحد أقصى
  async alarm() {
    const floor = await this.getFloor();
    if (!floor) return;

    if (floor.deadline > Date.now()) {
      // إنذار مبكر لسبب ما — أعد جدولة الإنذار للموعد الحقيقي
      await this.ctx.storage.setAlarm(floor.deadline);
      return;
    }

    // انتهت المهلة: أخبر الحامل أولاً، ثم حرّر الأرضية للجميع
    for (const { ws, att } of this.validatedSockets()) {
      if (att.id === floor.holderId) {
        this.sendJson(ws, { type: "floor_timeout" });
        break;
      }
    }
    await this.ctx.storage.delete(FLOOR_KEY);
    this.broadcast({ type: "floor_free" });
  }

  // ---------------------------------------------------------------
  // رسائل WebSocket الواردة
  // ---------------------------------------------------------------
  async webSocketMessage(ws, message) {
    const att = this.attachmentOf(ws);
    if (!att || !att.username) return; // التحقق ما زال جارياً — تجاهل

    if (typeof message === "string") {
      let msg;
      try {
        msg = JSON.parse(message);
      } catch {
        return; // إطارات غير صالحة تُتجاهل
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "floor_request") {
        const floor = await this.getFloor();
        if (!floor) {
          await this.grantFloor(ws, att);
        } else if (floor.holderId === att.id) {
          this.sendJson(ws, { type: "floor_granted" }); // إعادة تأكيد للحامل
        } else {
          this.sendJson(ws, { type: "floor_busy", username: floor.username });
        }
      } else if (msg.type === "floor_release") {
        const floor = await this.getFloor();
        if (floor && floor.holderId === att.id) {
          await this.releaseFloor();
        }
      }
      // الأنواع غير المعروفة تُتجاهل
      return;
    }

    // إطار ثنائي = صوت PCM خام — يُرحَّل فقط من حامل الأرضية
    let data = message;
    if (data instanceof ArrayBuffer) {
      if (data.byteLength === 0) return; // إطارات فارغة تُسقَط
    } else if (ArrayBuffer.isView(data)) {
      if (data.byteLength === 0) return;
    } else {
      return; // نوع ثنائي غير متوقع — تجاهل
    }
    const floor = await this.getFloor();
    if (!floor || floor.holderId !== att.id) return;
    this.broadcastAudio(ws, data);
  }

  // ---------------------------------------------------------------
  // انفصال عميل: تحرير الأرضية إن كان حاملها + بثّ "leave"
  // ---------------------------------------------------------------
  async handleDisconnect(ws) {
    const att = this.attachmentOf(ws);
    if (!att || !att.username) return; // لم يُتحقَّق أبداً — لا شيء يُعلَن

    // امنع التكرار إن وصل close و error معاً لنفس المقبس:
    // امسح الـ username من المرفق قبل البثّ (best effort)
    try {
      ws.serializeAttachment({ id: att.id, disconnected: true });
    } catch { /* المقبس مغلق بالفعل — البثّ أدناه يستثنيه صراحة */ }

    const floor = await this.getFloor();
    if (floor && floor.holderId === att.id) {
      await this.clearFloor();
      // floor_free تصل للعملاء الباقين (المقبس المنفصل مستثنى)
      this.broadcast({ type: "floor_free" }, ws);
    }
    this.broadcast({ type: "leave", username: att.username }, ws);
  }

  async webSocketClose(ws, code, reason, wasClean) {
    await this.handleDisconnect(ws);
  }

  async webSocketError(ws, error) {
    await this.handleDisconnect(ws);
    try {
      ws.close();
    } catch { /* أُغلق بالفعل */ }
  }
}
