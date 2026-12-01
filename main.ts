// -*- coding: utf-8 -*-
/**
 * =====================================================================
 *  «Call You» — خدمة الترحيل الحي (Live Push-to-Talk Relay) — v2 (A)
 *  Deno + WebSocket + PostgreSQL (Neon)
 * =====================================================================
 *  فكرة الخدمة: قناة واحدة حية — مستخدم واحد يتكلم في كل لحظة
 *  (half-duplex)، وصوته (PCM خام) يُرحَّل فوراً لبقية المتصلين.
 *
 *  لماذا Deno Deploy؟ لأن Vercel لا يحتفظ باتصالات WebSocket،
 *  فهذه الخدمة تعمل منفصلة وتتحقق من رموز الجلسات مباشرة ضد قاعدة
 *  Neon نفسها: الرمز الوارد من العميل يُجزّأ بـ sha256 ويُقارن مع
 *  cu_sessions.token_hash (نفس ما يخزّنه خادم تسجيل الدخول FastAPI).
 *
 *  متغير البيئة الوحيد: DATABASE_URL (رابط Neon — TLS مطلوب).
 *
 *  التشغيل المحلي:
 *    deno run --allow-net --allow-env main.ts
 *  (المنفذ من PORT أو 8000 افتراضياً)
 * =====================================================================
 */

import { Pool } from "npm:pg@8";

// -------------------------------------------------------------------
// الإعدادات — من البيئة فقط، لا أسرار في الكود
// -------------------------------------------------------------------
const DATABASE_URL = Deno.env.get("DATABASE_URL") ?? "";
const PORT = Number(Deno.env.get("PORT") ?? "8000");
const FLOOR_TIMEOUT_MS = 60_000; // تحرير تلقائي للأرضية بعد 60 ثانية

if (!DATABASE_URL) {
  console.error("DATABASE_URL is not set — relay cannot validate tokens");
}

// اتصال محلي (localhost) بلا TLS؛ أي مضيف آخر (Neon) يفرض TLS.
function sslFor(url: string): false | { rejectUnauthorized: boolean } {
  try {
    const u = new URL(url);
    if (u.hostname === "localhost" || u.hostname === "127.0.0.1") return false;
    if (u.searchParams.get("sslmode") === "disable") return false;
  } catch { /* رابط غير صالح — سيُبلَّغ عنه عند أول استعلام */ }
  return { rejectUnauthorized: false }; // شهادة Neon عبر SNI — قبول قياسي
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: sslFor(DATABASE_URL),
  max: 4,
});

// -------------------------------------------------------------------
// التحقق من رمز الجلسة — sha256(token) مقابل cu_sessions + مستخدم نشط
// -------------------------------------------------------------------
async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

interface UserInfo {
  username: string;
  display_name: string;
}

async function validateToken(token: string): Promise<UserInfo | null> {
  if (!token) return null;
  const hash = await sha256Hex(token);
  const res = await pool.query(
    `SELECT u.username, u.display_name
       FROM cu_sessions s
       JOIN cu_users u ON u.id = s.user_id
      WHERE s.token_hash = $1
        AND s.expires_at > now()
        AND u.is_active = true`,
    [hash],
  );
  if (res.rows.length === 0) return null;
  const row = res.rows[0];
  return {
    username: row.username,
    display_name: row.display_name ?? row.username,
  };
}

// -------------------------------------------------------------------
// حالة الغرفة (لكل isolate) + BroadcastChannel للربط بين الـ isolates
// -------------------------------------------------------------------
interface Client {
  id: string; // معرّف محلي فريد لكل اتصال (UUID)
  ws: WebSocket;
  username: string;
  display_name: string;
}

const clients = new Map<string, Client>();

interface FloorState {
  username: string;
  display_name: string;
  holderId: string | null; // client id إن كان المتكلم محلياً، وإلا null
  local: boolean;
  timer: number | null;
}

let floor: FloorState | null = null;

const channel = new BroadcastChannel("call-you-room");

// إرسال JSON لعميل محلي واحد (مع تجاهل المقابس الميتة)
function sendJson(client: Client, msg: Record<string, unknown>): void {
  try {
    if (client.ws.readyState === WebSocket.OPEN) {
      client.ws.send(JSON.stringify(msg));
    }
  } catch { /* مقبس ميت — سيُنظَّف عند close/error */ }
}

// إرسال JSON لكل العملاء المحليين (باستثناء معرّف اختياري)
function sendLocalAll(
  msg: Record<string, unknown>,
  excludeId?: string,
): void {
  for (const c of clients.values()) {
    if (excludeId && c.id === excludeId) continue;
    sendJson(c, msg);
  }
}

// بثّ JSON لكل العملاء في كل الـ isolates (المحلي + عبر BroadcastChannel)
function broadcastAll(
  msg: Record<string, unknown>,
  excludeId?: string,
): void {
  sendLocalAll(msg, excludeId);
  try {
    channel.postMessage({ kind: "json", msg, excludeId: excludeId ?? null });
  } catch { /* لا قناة — العمل المحلي اكتمل على أي حال */ }
}

// بثّ صوت PCM لكل العملاء عدا المرسل (محلياً + عبر BroadcastChannel)
function broadcastAudio(senderId: string, pcm: Uint8Array): void {
  for (const c of clients.values()) {
    if (c.id === senderId) continue;
    try {
      if (c.ws.readyState === WebSocket.OPEN) c.ws.send(pcm);
    } catch { /* مقبس ميت */ }
  }
  // عبر الـ isolates: PCM يُرمَّز base64 داخل رسالة القناة
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < pcm.length; i += CHUNK) {
    bin += String.fromCharCode(...pcm.subarray(i, i + CHUNK));
  }
  try {
    channel.postMessage({
      kind: "audio",
      from: senderId,
      data: btoa(bin),
    });
  } catch { /* تجاهل */ }
}

// استقبال رسائل الـ isolates الأخرى
channel.onmessage = (ev: MessageEvent) => {
  const m = ev.data as {
    kind?: string;
    msg?: Record<string, unknown>;
    excludeId?: string | null;
    from?: string;
    data?: string;
  };
  if (!m || typeof m !== "object") return;

  if (m.kind === "audio" && typeof m.data === "string") {
    const bin = atob(m.data);
    const pcm = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) pcm[i] = bin.charCodeAt(i);
    for (const c of clients.values()) {
      try {
        if (c.ws.readyState === WebSocket.OPEN) c.ws.send(pcm);
      } catch { /* مقبس ميت */ }
    }
    return;
  }

  if (m.kind === "json" && m.msg) {
    const msg = m.msg;
    // تتبّع حالة الأرضية القادمة من isolates أخرى (best-effort)
    if (msg.type === "talking" && typeof msg.username === "string") {
      if (!floor) {
        floor = {
          username: msg.username,
          display_name: String(msg.display_name ?? msg.username),
          holderId: null,
          local: false,
          timer: null,
        };
      }
    } else if (msg.type === "floor_free") {
      if (floor && !floor.local) floor = null;
    }
    sendLocalAll(msg, m.excludeId ?? undefined);
  }
};

// -------------------------------------------------------------------
// منطق الأرضية (Floor Control) — متكلم واحد فقط
// -------------------------------------------------------------------
function clearFloorTimer(): void {
  if (floor?.timer !== null && floor?.timer !== undefined) {
    clearTimeout(floor.timer);
  }
}

function releaseFloor(broadcast = true): void {
  if (!floor) return;
  clearFloorTimer();
  floor = null;
  if (broadcast) broadcastAll({ type: "floor_free" });
}

function grantFloor(client: Client): void {
  clearFloorTimer();
  const timer = setTimeout(() => {
    // مهلة الأمان: 60 ثانية كلام متواصل كحد أقصى
    if (floor && floor.holderId === client.id) {
      try {
        if (client.ws.readyState === WebSocket.OPEN) {
          sendJson(client, { type: "floor_timeout" });
        }
      } catch { /* تجاهل */ }
      releaseFloor(true);
    }
  }, FLOOR_TIMEOUT_MS);

  floor = {
    username: client.username,
    display_name: client.display_name,
    holderId: client.id,
    local: true,
    timer,
  };
  sendJson(client, { type: "floor_granted" });
  broadcastAll({
    type: "talking",
    username: client.username,
    display_name: client.display_name,
  });
}

function handleTextMessage(client: Client, text: string): void {
  let msg: { type?: string };
  try {
    msg = JSON.parse(text);
  } catch {
    return; // إطارات غير صالحة تُتجاهل
  }

  if (msg.type === "floor_request") {
    if (!floor) {
      grantFloor(client);
    } else if (floor.holderId === client.id) {
      sendJson(client, { type: "floor_granted" }); // إعادة تأكيد للحامل
    } else {
      sendJson(client, { type: "floor_busy", username: floor.username });
    }
  } else if (msg.type === "floor_release") {
    if (floor && floor.holderId === client.id) {
      releaseFloor(true);
    }
  }
}

function handleDisconnect(client: Client): void {
  if (!clients.has(client.id)) return;
  clients.delete(client.id);
  if (floor && floor.holderId === client.id) {
    releaseFloor(true); // يبث floor_free للجميع
  }
  broadcastAll(
    { type: "leave", username: client.username },
    client.id,
  );
}

// -------------------------------------------------------------------
// خادم HTTP + WebSocket
// -------------------------------------------------------------------
Deno.serve({ port: PORT }, async (req: Request) => {
  const url = new URL(req.url);

  if (url.pathname === "/") {
    return Response.json({ ok: true, app: "call-you-live" });
  }

  if (url.pathname !== "/ws") {
    return new Response("not found", { status: 404 });
  }

  const upgrade = req.headers.get("upgrade") ?? "";
  if (upgrade.toLowerCase() !== "websocket") {
    return new Response("expected websocket upgrade", { status: 426 });
  }

  const token = url.searchParams.get("token") ?? "";
  const { socket, response } = Deno.upgradeWebSocket(req);
  const clientId = crypto.randomUUID();
  let client: Client | null = null;

  socket.onopen = async () => {
    let user: UserInfo | null = null;
    try {
      user = await validateToken(token);
    } catch (err) {
      console.error("token validation failed:", err);
    }
    if (!user) {
      try {
        socket.close(4401, "invalid, expired or inactive session");
      } catch { /* أُغلق بالفعل */ }
      return;
    }

    client = {
      id: clientId,
      ws: socket,
      username: user.username,
      display_name: user.display_name,
    };
    clients.set(clientId, client);

    // قائمة الأعضاء الحاليين للوافد الجديد (تشمل نفسه)
    sendJson(client, {
      type: "members",
      members: [...clients.values()].map((c) => ({
        username: c.username,
        display_name: c.display_name,
      })),
    });
    // إعلان انضمامه للآخرين
    broadcastAll(
      {
        type: "join",
        username: client.username,
        display_name: client.display_name,
      },
      clientId,
    );
  };

  socket.onmessage = async (ev: MessageEvent) => {
    if (!client) return; // لم يُتحقق بعد — تجاهل
    if (typeof ev.data === "string") {
      handleTextMessage(client, ev.data);
      return;
    }
    // إطار ثنائي = صوت PCM خام — يُرحَّل فقط من حامل الأرضية
    if (!floor || floor.holderId !== client.id) return;
    let pcm: Uint8Array;
    if (ev.data instanceof Uint8Array) {
      pcm = ev.data;
    } else if (ev.data instanceof ArrayBuffer) {
      pcm = new Uint8Array(ev.data);
    } else if (ev.data instanceof Blob) {
      pcm = new Uint8Array(await ev.data.arrayBuffer());
    } else {
      return;
    }
    if (pcm.length === 0) return;
    broadcastAudio(client.id, pcm);
  };

  socket.onclose = () => {
    if (client) handleDisconnect(client);
  };
  socket.onerror = () => {
    if (client) handleDisconnect(client);
    try {
      socket.close();
    } catch { /* أُغلق بالفعل */ }
  };

  return response;
});
