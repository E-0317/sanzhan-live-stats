import { put, list } from "@vercel/blob";
import crypto from "node:crypto";

const BLOB_PATH = "sanzhan-live-stats/data.json";
// Site admin login (name/server/season/password set by E); only the combined hash is stored.
const SITE_ADMIN_HASH = "d3c260d31e1a8f6c9eb2b17ca3942138b69b80dcfc35030e5f80ed972ca69a80";
const ADMIN_HASH = SITE_ADMIN_HASH; // fallback signing secret only
// Server-only secret for signing login tokens. Set in Vercel env; never in code.
const AUTH_SECRET = process.env.AUTH_SECRET || ADMIN_HASH;

const newAlliance = (name = "同盟數據中心", server = "", season = "") => ({
  id: crypto.randomUUID().slice(0, 8),
  name, server, season,
  passwordHash: null,
  members: [],
  history: [],
  activity: [],
});
const emptyData = () => ({ alliances: [{ ...newAlliance(), id: "main" }], updatedAt: null });

const sha256 = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const alliancePwHash = (allianceId, password) => sha256(`sanzhan:${allianceId}:${password}`);

function isSiteAdminLogin(name, server, season, password) {
  const combined = [
    String(name ?? "").trim().toUpperCase(),
    String(server ?? "").trim().padStart(4, "0"),
    String(season ?? "").trim().toUpperCase(),
    String(password ?? "").trim(),
  ].join("|");
  return crypto.timingSafeEqual(Buffer.from(sha256(combined)), Buffer.from(SITE_ADMIN_HASH));
}
const norm = (v) => String(v ?? "").trim().toLowerCase();
const sameAllianceIdentity = (a, name, server, season) =>
  norm(a.name) === norm(name) && norm(a.server) === norm(server) && norm(a.season) === norm(season);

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
  a.activity = Array.isArray(data.activity) ? data.activity : [];
  return { alliances: [a], updatedAt: data.updatedAt || null };
}

// Strip secrets; alliance-scope viewers only ever receive their own alliance.
function publicView(data, auth) {
  const clean = (a) => ({
    id: a.id, name: a.name, server: a.server, season: a.season,
    hasPassword: !!a.passwordHash,
    members: a.members || [], history: a.history || [], activity: a.activity || [],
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

const cleanStatus = (v) => {
  const s = String(v ?? "").trim().toUpperCase();
  if (["Y", "YES", "有", "已出席", "已交", "已起營"].includes(s)) return "Y";
  if (["N", "NO", "未有", "沒有", "未出席", "未交", "未起營"].includes(s)) return "N";
  if (["N/A", "NA", "豁免"].includes(s)) return "N/A";
  if (s === "請假") return "請假";
  return "";
};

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
    // Monitoring-panel statuses: attendance / battle report / camp.
    attendance: cleanStatus(m.attendance),
    report: cleanStatus(m.report),
    camp: cleanStatus(m.camp),
    note: str(m.note, 80),
    updatedAt: new Date().toISOString(),
  };
}

// --- ally monitoring: per-member snapshots + recent-change log ---
// Data only ever comes from member entry / admin import (the game has no
// public alliance API), so snapshots are taken on each save or import.
const snapshotOf = (m, t) => ({
  t: t || m.updatedAt || new Date().toISOString(),
  power: m.power || 0, merit: m.merit || 0, contribution: m.contribution || 0,
  siege: m.siege || 0, flips: m.flips || 0,
});

function withHistory(member, old) {
  const history = Array.isArray(old?.history) ? old.history.slice(-60) : [];
  // Members recorded before the monitoring panel have no snapshots yet:
  // seed a baseline from their previous values so the first new update
  // already shows a change.
  if (old && !history.length) history.push(snapshotOf(old, old.updatedAt));
  const point = snapshotOf(member);
  const last = history[history.length - 1];
  if (last && Date.now() - new Date(last.t).getTime() < 5 * 60000) {
    history[history.length - 1] = point;
  } else {
    history.push(point);
  }
  member.history = history.slice(-60);
  return member;
}

function logActivity(alliance, entry) {
  if (!Array.isArray(alliance.activity)) alliance.activity = [];
  alliance.activity.push({ t: new Date().toISOString(), ...entry });
  alliance.activity = alliance.activity.slice(-200);
}

const TRACKED = ["group", "power", "merit", "contribution", "siege", "flips", "city", "attendance", "report", "camp", "note"];
function applyMember(alliance, incoming, source) {
  const i = alliance.members.findIndex((m) => m.name === incoming.name);
  const old = i >= 0 ? alliance.members[i] : null;
  // Roster imports often omit the monitoring columns; a blank there must
  // not wipe statuses an admin already recorded. (Entry-form saves may
  // still clear a status deliberately by choosing 未填.)
  if (source === "import" && old) {
    for (const k of ["attendance", "report", "camp", "note"]) {
      if (!incoming[k] && old[k]) incoming[k] = old[k];
    }
  }
  const member = withHistory(incoming, old);
  if (i >= 0) alliance.members[i] = member;
  else alliance.members.push(member);
  const changed = !old || TRACKED.some((k) => (old[k] ?? "") !== (member[k] ?? ""));
  if (source === "upsert" || changed) {
    logActivity(alliance, {
      name: member.name,
      type: old ? "update" : "join",
      detail: old
        ? (changed ? "數據已更新" : "重新儲存（數值未變）")
        : "新增成員數據",
      powerDelta: old ? member.power - (old.power || 0) : null,
      meritDelta: old ? member.merit - (old.merit || 0) : null,
      contributionDelta: old ? member.contribution - (old.contribution || 0) : null,
    });
  }
  return changed;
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

    // Create alliance (self-service from the login screen, or by site admin).
    if (body.action === "createAlliance") {
      const name = str(body.name, 40), server = str(body.server, 40), season = str(body.season, 40);
      const pw = String(body.alliancePassword || "");
      if (!name || !server || !season) return res.status(400).json({ error: "請填寫同盟名字、區服和賽季" });
      if (!/^\d{1,4}$/.test(server)) return res.status(400).json({ error: "區服只能輸入數字，最多四位數" });
      if (pw.length < 4) return res.status(400).json({ error: "請設定至少 4 位同盟密碼" });
      if (norm(name) === "admin") return res.status(400).json({ error: "此同盟名字已被保留" });
      if (data.alliances.length >= 20) return res.status(400).json({ error: "同盟數量已達上限 20" });
      if (data.alliances.some((a) => sameAllianceIdentity(a, name, server, season))) {
        return res.status(400).json({ error: "此同盟已存在（名字＋區服＋賽季相同），請直接登入" });
      }
      const a = newAlliance(name, server, season);
      a.passwordHash = alliancePwHash(a.id, pw);
      data.alliances.push(a);
      await writeData(data);
      if (auth?.scope === "master") return res.status(200).json(publicView(data, auth));
      return res.status(200).json({
        token: makeToken("alliance", a.id),
        ...publicView(data, { scope: "alliance", aid: a.id }),
      });
    }

    // Login with alliance name + server + season + password.
    // Site admin credentials unlock every alliance; an alliance's own
    // credentials unlock only that alliance (others stay hidden).
    if (body.action === "login") {
      const { name, server, season } = body;
      const password = String(body.password || "");
      if (!str(name, 40) || !str(server, 40) || !str(season, 40) || !password) {
        return res.status(400).json({ error: "請填寫同盟名字、區服、賽季和密碼" });
      }
      if (!/^\d{1,4}$/.test(str(server, 40))) {
        return res.status(400).json({ error: "區服只能輸入數字，最多四位數" });
      }
      if (isSiteAdminLogin(name, server, season, password)) {
        return res.status(200).json({ token: makeToken("master"), ...publicView(data, { scope: "master" }) });
      }
      const own = data.alliances.find((a) => sameAllianceIdentity(a, name, server, season));
      if (!own) return res.status(401).json({ error: "找不到此同盟，請檢查名字、區服和賽季，或先創建同盟" });
      if (!own.passwordHash) return res.status(401).json({ error: "此同盟尚未設定密碼，請聯絡網站管理員" });
      if (own.passwordHash !== alliancePwHash(own.id, password)) {
        return res.status(401).json({ error: "密碼錯誤" });
      }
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
      const exists = alliance.members.some((m) => m.name === member.name);
      if (!exists && alliance.members.length >= 300) {
        return res.status(400).json({ error: "此同盟成員已達上限 300" });
      }
      applyMember(alliance, member, "upsert");
      await writeData(data, alliance);
      return res.status(200).json(publicView(data, auth));
    }

    // Below: alliance admins manage only their own alliance;
    // the site admin (scope master) manages every alliance.

    if (body.action === "setAlliancePassword") {
      const pw = String(body.alliancePassword || "");
      if (pw.length < 4) return res.status(400).json({ error: "同盟密碼至少 4 位" });
      alliance.passwordHash = alliancePwHash(alliance.id, pw);
      await writeData(data);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "deleteAlliance") {
      if (!isMasterAuth) return res.status(403).json({ error: "只有網站管理員可以刪除同盟" });
      if (data.alliances.length <= 1) return res.status(400).json({ error: "至少要保留一個同盟" });
      data.alliances = data.alliances.filter((a) => a.id !== alliance.id);
      await writeData(data);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "delete") {
      const target = str(body.name, 40);
      const existed = alliance.members.some((m) => m.name === target);
      alliance.members = alliance.members.filter((m) => m.name !== target);
      if (existed) logActivity(alliance, { name: target, type: "delete", detail: "成員數據已刪除" });
      await writeData(data, alliance);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "import") {
      const incoming = (Array.isArray(body.members) ? body.members : []).map(cleanMember).filter(Boolean).slice(0, 300);
      if (!incoming.length) return res.status(400).json({ error: "沒有可匯入的數據" });
      if (body.mode === "replace") {
        // Keep each returning member's snapshot history across a replace
        // import, so change alerts survive the admin's daily re-import.
        const oldByName = new Map(alliance.members.map((m) => [m.name, m]));
        alliance.members = [];
        for (const m of incoming) {
          const old = oldByName.get(m.name);
          if (old) alliance.members.push(old);
          applyMember(alliance, m, "import");
        }
      } else {
        for (const m of incoming) {
          const exists = alliance.members.some((x) => x.name === m.name);
          if (exists || alliance.members.length < 300) applyMember(alliance, m, "import");
        }
      }
      logActivity(alliance, {
        name: "管理員匯入", type: "import",
        detail: (body.mode === "replace" ? "匯入並取代全部" : "匯入並合併") + "，共 " + incoming.length + " 人",
      });
      await writeData(data, alliance);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "settings") {
      alliance.name = str(body.settings?.allianceName, 40) || alliance.name;
      const newServer = str(body.settings?.server, 40);
      if (newServer && !/^\d{1,4}$/.test(newServer)) {
        return res.status(400).json({ error: "區服只能輸入數字，最多四位數" });
      }
      alliance.server = newServer;
      alliance.season = str(body.settings?.season, 40);
      await writeData(data);
      return res.status(200).json(publicView(data, auth));
    }
    if (body.action === "clear") {
      alliance.members = [];
      alliance.history = [];
      alliance.activity = [];
      logActivity(alliance, { name: "管理員", type: "clear", detail: "已清空同盟數據" });
      await writeData(data, alliance);
      return res.status(200).json(publicView(data, auth));
    }
    return res.status(400).json({ error: "未知操作" });
  } catch (e) {
    return res.status(500).json({ error: "伺服器錯誤，請稍後再試" });
  }
}
