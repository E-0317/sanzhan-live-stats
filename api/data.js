import { put, list } from "@vercel/blob";
import crypto from "node:crypto";

const BLOB_PATH = "sanzhan-live-stats/data.json";
// Admin password is the same one E set for the alliance law site; only its hash is stored.
const ADMIN_HASH = "2dbf04f348e557bd67f6509a697e5b1e4d1cc4b98016f319331649e582a697f2";

const emptyData = () => ({
  settings: { allianceName: "同盟數據中心", server: "", season: "" },
  members: [],
  history: [],
  updatedAt: null,
});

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
  return { ...emptyData(), ...data, settings: { ...emptyData().settings, ...(data.settings || {}) } };
}

async function writeData(data) {
  data.updatedAt = new Date().toISOString();
  const totals = data.members.reduce(
    (a, m) => ({
      power: a.power + (m.power || 0),
      merit: a.merit + (m.merit || 0),
      contribution: a.contribution + (m.contribution || 0),
    }),
    { power: 0, merit: 0, contribution: 0 }
  );
  const point = { t: data.updatedAt, members: data.members.length, ...totals };
  const last = data.history[data.history.length - 1];
  if (last && Date.now() - new Date(last.t).getTime() < 60000) data.history[data.history.length - 1] = point;
  else data.history.push(point);
  data.history = data.history.slice(-500);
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

    if (body.action === "upsert") {
      const member = cleanMember(body.member);
      if (!member) return res.status(400).json({ error: "請填寫玩家名稱" });
      const i = data.members.findIndex((m) => m.name === member.name);
      if (i >= 0) data.members[i] = member;
      else {
        if (data.members.length >= 300) return res.status(400).json({ error: "成員已達上限 300" });
        data.members.push(member);
      }
      return res.status(200).json(await writeData(data));
    }

    // Everything below is admin-only.
    if (!isAdmin(body.password)) return res.status(401).json({ error: "管理員密碼錯誤" });

    if (body.action === "delete") {
      data.members = data.members.filter((m) => m.name !== str(body.name, 40));
      return res.status(200).json(await writeData(data));
    }
    if (body.action === "import") {
      const incoming = (Array.isArray(body.members) ? body.members : []).map(cleanMember).filter(Boolean).slice(0, 300);
      if (!incoming.length) return res.status(400).json({ error: "沒有可匯入的數據" });
      if (body.mode === "replace") data.members = incoming;
      else {
        for (const m of incoming) {
          const i = data.members.findIndex((x) => x.name === m.name);
          if (i >= 0) data.members[i] = m; else if (data.members.length < 300) data.members.push(m);
        }
      }
      return res.status(200).json(await writeData(data));
    }
    if (body.action === "settings") {
      data.settings = {
        allianceName: str(body.settings?.allianceName, 40) || "同盟數據中心",
        server: str(body.settings?.server, 40),
        season: str(body.settings?.season, 40),
      };
      return res.status(200).json(await writeData(data));
    }
    if (body.action === "clear") {
      data.members = [];
      data.history = [];
      return res.status(200).json(await writeData(data));
    }
    return res.status(400).json({ error: "未知操作" });
  } catch (e) {
    return res.status(500).json({ error: "伺服器錯誤，請稍後再試" });
  }
}
