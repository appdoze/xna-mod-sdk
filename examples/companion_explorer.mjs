#!/usr/bin/env node
// Zero-dependency Node.js 18+ companion client for `xna-mod-api serve` (Terraria + Stardew Valley).
// Usage:
//   Terminal 1: xna-mod-api serve --port 7890
//   Terminal 2: node examples/companion_explorer.mjs [terraria|stardew]

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const BASE = "http://127.0.0.1:7890";
const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function apiGet(route, params = {}) {
  const qs = new URLSearchParams(params).toString();
  const res = await fetch(`${BASE}${route}${qs ? "?" + qs : ""}`);
  const body = await res.json();
  if (!body.ok) throw new Error(body.error || `HTTP ${res.status}`);
  return body.data;
}

async function apiPost(route, payload, params = {}) {
  const qs = new URLSearchParams(params).toString();
  const res = await fetch(`${BASE}${route}${qs ? "?" + qs : ""}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const body = await res.json();
  if (!body.ok) throw new Error(body.error || `HTTP ${res.status}`);
  return body.data;
}

const game = process.argv[2] || "terraria";
const health = await apiGet("/api/health");
console.log(`[health] v${health.version} loaded=${health.loaded_games.join(",")}`);

const info = await apiGet("/api/assembly/info", { game });
console.log(
  `[${game}] types=${info.type_count} methods=${info.method_count} fields=${info.field_count} xml_docs=${info.xml_docs_loaded}`
);

const sampleFile =
  game === "terraria"
    ? path.join(__dirname, "terraria_qol_bundle.xmod.json")
    : path.join(__dirname, "stardew_wallet_unlocker.xmod.json");

const pkg = JSON.parse(fs.readFileSync(sampleFile, "utf8"));
const verified = await apiPost("/api/mods/verify", pkg, { game });
console.log(
  `[verify] ${verified.id} OK -> ${verified.il_sites.length} IL site(s), ${verified.xnb_assets_verified.length} XNB asset(s)`
);
