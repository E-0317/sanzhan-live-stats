import { put, list } from "@vercel/blob";
import crypto from "node:crypto";

const BLOB_PATH = "sanzhan-live-stats/data.json";
// Master admin password (same one E set for the alliance law site); only its hash is stored.
const ADMIN_HASH = "2dbf04f348e557bd67f6509a697e5b1e4d1cc4b98016f319331649e582a697f2";
// Server-only secret for signing login tokens. Set in Vercel env; never in code.
const AUTH_SECRET = process.env.AUTH_SECRET || ADMIN_HASH;

const newAlliance = (name = "同盟數據中心", server = "", season = "") => ({
  id: crypto.randomUUID().slice(0, 8),
  name, server, season,
  passwordHash: null,
  members: [],
  history: [],
});
const emptyData = () => ({ alliances: [{ ...newAlliance(), id: "main" }], updatedAt: null });

const sha256 = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const alliancePwHash = (allianceId, password) => sha256(`sanzhan:${allianceId}:${password}`);

function isMaster(password) {
  if (!password) return false;
  return crypto.timingSafeEqual(Buffer.from(sha256(password)), Buffer.from(ADMIN_HASH));
}

// --- login tokens (HMAC-signed, 7 days) ---
function makeToken(scope, allianceId) {
  const payload = Buffer.from(JSON.stringify({
    scope, aid: allianceId || null, exp: Date.now() + 7 * 864e5,
  })).toString("base64url");
  const sig = crypto.createHmac("sha256", AUTH_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}
function readToken(req) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const expected = crypto.createHmac("sha256", AUTH_SECRET).update(payload).digest("base64url");
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (!data.exp || data.exp < Date.now()) return null;
    return data;
  } catch { return null; }
}

async function readData() {
  const { blobs } = await list({ prefix: BLOB_PATH, limit: 1 });
  if (!blobs.length) return emptyData();
  const res = await fetch(`${blobs[0].url}?t=${Date.now()}`, { cache: "no-store" });
  if (!res.ok) return emptyData();
  const data = await res.json();
  if (Array.isArray(data.alliances) && data.alliances.length) return data;
  const a = newAlliance(
    data.settings?.allianceName || "同盟數據中心",
    data.settings?.server || "",
    data.settings?.season || ""
  );
  a.id = "main";
  a.members = Array.isArray(data.members) ? data.members : [];
  a.history = Array.isArray(data.history) ? data.history : [];
  return { alliances: [a], updatedAt: data.updatedAt || null };
}

// Strip secrets; alliance-scope viewers only ever receive their own alliance.
function publicView(data, auth) {
  const clean = (a) => ({
    id: a.id, name: a.name, server: a.server, season: a.season,
    hasPassword: !!a.passwordHash,
    members: a.members || [], history: a.history || [],
  });
  if (auth?.scope === "master") {
    return { scope: "master", alliances: data.alliances.map(clean), updatedAt: data.updatedAt };
  }
  const own = data.alliances.find((a) => a.id === auth?.aid);
  return { scope: "alliance", alliances: own ? [clean(own)] : [], updatedAt: data.updatedAt };
}

async function writeData(data, changedAlliance) {
  data.updatedAt = new Date().toISOString();
  if (changedAlliance) {
    const totals = changedAlliance.members.reduce(
      (acc, m) => ({
        power: acc.power + (m.power || 0),
        merit: acc.merit + (m.merit || 0),
        contribution: acc.contribution + (m.contribution || 0),
      }),
      { power: 0, merit: 0, contribution: 0 }
    );
    const point = { t: data.updatedAt, members: changedAlliance.members.length, ...totals };
    const last = changedAlliance.history[changedAlliance.history.length - 1];
    if (last && Date.now() - new Date(last.t).getTime() < 60000) changedAlliance.history[changedAlliance.history.length - 1] = point;
    else changedAlliance.history.push(point);
    changedAlliance.history = changedAlliance.history.slice(-500);
  }
  await put(BLOB_PATH, JSON.stringify(data), {
    access: "public",
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: "application/json",
    cacheControlMaxAge: 0,
  });
  return data;
}

const num = (v) => {
  const n = Number(String(v ?? "").replace(/,/g, ""));
  return Number.isFinite(n) && n >= 0 ? Math.min(Math.round(n), 999999999) : 0;
};
const str = (v, max) => String(v ?? "").trim().slice(0, max);

function cleanMember(m) {
  const name = str(m?.name, 40);
  if (!name) return null;
  return {
    name,
    group: str(m.group, 30) || "未分團",
    power: num(m.power),
    merit: num(m.merit),
    contribution: num(m.contribution),
    siege: num(m.siege),
    flips: num(m.flips),
    city: Math.min(num(m.city), 30),
    note: str(m.note, 80),
    updatedAt: new Date().toISOString(),
  };
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  try {
    const auth = readToken(req);
    const data = await readData();

    if (req.method === "GET") {
      if (!auth) return res.status(401).json({ error: "請先輸入同盟密碼", locked: true });
      return res.status(200).json(publicView(data, auth));
    }
    if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

    const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body || {};

    // Login: master password unlocks everything; an alliance password
    // unlocks only that alliance (its name stays hidden until then).
    if (body.action === "login") {
      const password = String(body.password || "");
      if (!password) return res.status(400).json({ error: "請輸入密碼" });
      if (isMaster(password)) {
        return res.status(200).json({ token: makeToken("master"), ...publicView(data, { scope: "master" }) });
      }
      const own = data.alliances.find(
        (a) => a.passwordHash && a.passwordHash === alliancePwHash(a.id, password)
      );
      if (!own) return res.status(401).json({ error: "密碼錯誤，或該同盟尚未設定密碼" });
      return res.status(200).json({
        token: makeToken("alliance", own.id),
        ...publicView(data, { scope: "alliance", aid: own.id }),
      });
    }

    if (!auth) return res.status(401).json({ error: "請先輸入同盟密碼", locked: true });
    const isMasterAuth = auth.scope === "master";
    const alliance = isMasterAuth
      ? data.alliances.find((a) => a.id === body.allianceId) || data.alliances[0]
      : data.alliances.find((a) => a.id === auth.aid);
    if (!alliance) return res.status(401).json({ error: "登入已失效，請重新輸入密碼", locked: true });

    // Members of an alliance may enter/update data for their own alliance.
    if (body.action === "upsert") {
      const member = cleanMember(body.member);
      if (!member) return res.status(400).json({ error: "請填寫玩家名稱" });
      const i = alliance.members.findIndex((m) => m.name === member.name);
      if (i >= 0) alliance.members[i] = member;
      else {
        if (alliance.members.length >= 300) return res.status(400).json({ error: "此同盟成員已達上限 300" });
        alliance.members.push(member);
      }
      await writeData(data, alliance);
      return res.status(200).json(publicView(data, auth));
    }

    // Everything below needs the master admin password.
    if (!isMaster(body.password)) return res.status(401).json({ error: "管理員密碼錯誤" });

    if (body.action === "createAlliance") {
      if (data.alliances.length >= 20) return res.status(400).json({ error: "同盟數量已達上限 20" });
      const name = str(body.name, 40);
      if (!name) return res.status(400).json({ error: "請填寫同盟名稱" });
      const pw = String(body.alliancePassword || "");
      if (pw.length < 4) return res.status(400).json({ error: "請為新同盟設定至少 4 位密碼" });
      if (isMaster(pw)) return res.status(400).json({ error: "同盟密碼不能與管理員密碼相同" });
      const a = newAlliance(name, str(body.server, 40), str(body.season, 40));
      if (data.alliances.some((x) => x.passwordHash === alliancePwHash(x.id, pw))) {
        return res.status(400).json({ error: "此密碼已被其他同盟使用，請換一個" });
      }
      a.passwordHash = alliancePwHash(a.id, pw);
      data.alliances.push(a);
      await writeData(data);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "setAlliancePassword") {
      const pw = String(body.alliancePassword || "");
      if (pw.length < 4) return res.status(400).json({ error: "同盟密碼至少 4 位" });
      if (isMaster(pw)) return res.status(400).json({ error: "同盟密碼不能與管理員密碼相同" });
      if (data.alliances.some((x) => x.id !== alliance.id && x.passwordHash === alliancePwHash(x.id, pw))) {
        return res.status(400).json({ error: "此密碼已被其他同盟使用，請換一個" });
      }
      alliance.passwordHash = alliancePwHash(alliance.id, pw);
      await writeData(data);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "deleteAlliance") {
      if (data.alliances.length <= 1) return res.status(400).json({ error: "至少要保留一個同盟" });
      data.alliances = data.alliances.filter((a) => a.id !== alliance.id);
      await writeData(data);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "delete") {
      alliance.members = alliance.members.filter((m) => m.name !== str(body.name, 40));
      await writeData(data, alliance);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "import") {
      const incoming = (Array.isArray(body.members) ? body.members : []).map(cleanMember).filter(Boolean).slice(0, 300);
      if (!incoming.length) return res.status(400).json({ error: "沒有可匯入的數據" });
      if (body.mode === "replace") alliance.members = incoming;
      else {
        for (const m of incoming) {
          const i = alliance.members.findIndex((x) => x.name === m.name);
          if (i >= 0) alliance.members[i] = m; else if (alliance.members.length < 300) alliance.members.push(m);
        }
      }
      await writeData(data, alliance);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "settings") {
      alliance.name = str(body.settings?.allianceName, 40) || alliance.name;
      alliance.server = str(body.settings?.server, 40);
      alliance.season = str(body.settings?.season, 40);
      await writeData(data);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "clear") {
      alliance.members = [];
      alliance.history = [];
      await writeData(data, alliance);
      return res.status(200).json(publicView(data, auth));
    }
    return res.status(400).json({ error: "未知操作" });
  } catch (e) {
    return res.status(500).json({ error: "伺服器錯誤，請稍後再試" });
  }
}
