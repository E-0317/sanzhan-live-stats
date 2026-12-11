import { put, list } from "@vercel/blob";
import crypto from "node:crypto";

const BLOB_PATH = "sanzhan-live-stats/data.json";
// Admin password is the same one E set for the alliance law site; only its hash is stored.
const ADMIN_HASH = "2dbf04f348e557bd67f6509a697e5b1e4d1cc4b98016f319331649e582a697f2";

const newAlliance = (name = "同盟數據中心", server = "", season = "") => ({
  id: crypto.randomUUID().slice(0, 8),
  name, server, season,
  members: [],
  history: [],
});
const emptyData = () => ({ alliances: [{ ...newAlliance(), id: "main" }], updatedAt: null });

function isAdmin(password) {
  if (!password) return false;
  const hash = crypto.createHash("sha256").update(String(password)).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(ADMIN_HASH));
}

async function readData() {
  const { blobs } = await list({ prefix: BLOB_PATH, limit: 1 });
  if (!blobs.length) return emptyData();
  const res = await fetch(`${blobs[0].url}?t=${Date.now()}`, { cache: "no-store" });
  if (!res.ok) return emptyData();
  const data = await res.json();
  if (Array.isArray(data.alliances) && data.alliances.length) return data;
  // Migrate legacy single-alliance format.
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
    if (req.method === "GET") return res.status(200).json(await readData());
    if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

    const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body || {};
    const data = await readData();
    const alliance = data.alliances.find((a) => a.id === body.allianceId) || data.alliances[0];

    if (body.action === "upsert") {
      const member = cleanMember(body.member);
      if (!member) return res.status(400).json({ error: "請填寫玩家名稱" });
      const i = alliance.members.findIndex((m) => m.name === member.name);
      if (i >= 0) alliance.members[i] = member;
      else {
        if (alliance.members.length >= 300) return res.status(400).json({ error: "此同盟成員已達上限 300" });
        alliance.members.push(member);
      }
      return res.status(200).json(await writeData(data, alliance));
    }

    // Everything below is admin-only.
    if (!isAdmin(body.password)) return res.status(401).json({ error: "管理員密碼錯誤" });

    if (body.action === "createAlliance") {
      if (data.alliances.length >= 20) return res.status(400).json({ error: "同盟數量已達上限 20" });
      const name = str(body.name, 40);
      if (!name) return res.status(400).json({ error: "請填寫同盟名稱" });
      data.alliances.push(newAlliance(name, str(body.server, 40), str(body.season, 40)));
      return res.status(200).json(await writeData(data));
    }
    if (body.action === "deleteAlliance") {
      if (data.alliances.length <= 1) return res.status(400).json({ error: "至少要保留一個同盟" });
      data.alliances = data.alliances.filter((a) => a.id !== alliance.id);
      return res.status(200).json(await writeData(data));
    }
    if (body.action === "delete") {
      alliance.members = alliance.members.filter((m) => m.name !== str(body.name, 40));
      return res.status(200).json(await writeData(data, alliance));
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
      return res.status(200).json(await writeData(data, alliance));
    }
    if (body.action === "settings") {
      alliance.name = str(body.settings?.allianceName, 40) || alliance.name;
      alliance.server = str(body.settings?.server, 40);
      alliance.season = str(body.settings?.season, 40);
      return res.status(200).json(await writeData(data));
    }
    if (body.action === "clear") {
      alliance.members = [];
      alliance.history = [];
      return res.status(200).json(await writeData(data, alliance));
    }
    return res.status(400).json({ error: "未知操作" });
  } catch (e) {
    return res.status(500).json({ error: "伺服器錯誤，請稍後再試" });
  }
}
