#!/usr/bin/env python3
"""Zero-dependency Python companion client for `xna-mod-api serve` (Terraria + Stardew Valley).

Usage:
    # Terminal 1: xna-mod-api serve --port 7890
    # Terminal 2: python examples/companion_explorer.py [terraria|stardew]
"""

import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

BASE_URL = "http://127.0.0.1:7890"


def api_get(path: str, params: dict | None = None) -> dict:
    url = BASE_URL + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(url, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not data.get("ok"):
        raise RuntimeError(data.get("error", "API error"))
    return data["data"]


def api_post(path: str, payload: dict, params: dict | None = None) -> dict:
    url = BASE_URL + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not data.get("ok"):
        raise RuntimeError(data.get("error", "API error"))
    return data["data"]


def main() -> None:
    game = sys.argv[1] if len(sys.argv) > 1 else "stardew"
    health = api_get("/api/health")
    print(f"[health] v{health['version']} loaded={health['loaded_games']} csrf={health['csrf_guard']}")

    asm = api_get("/api/assembly/info", {"game": game})
    print(
        f"[{game}] types={asm['type_count']} methods={asm['method_count']} "
        f"fields={asm['field_count']} xml_docs={asm['xml_docs_loaded']}"
    )

    doc = api_get("/api/doctor", {"game": game})
    print(f"[{game}] doctor installed={doc['installed_count']} warnings={len(doc['warnings'])}")

    if game == "stardew":
        ach = api_get("/api/xnb/inspect", {"game": "stardew", "asset": "Data/Achievements.xnb"})
        entries = ach["body"].get("entries", {})
        print(f"[stardew] Data/Achievements.xnb decoded {len(entries)} entries via pure-Rust LZX")
        sample = Path(__file__).parent / "stardew_speed_and_stamina.xmod.json"
    else:
        img = api_get("/api/xnb/inspect", {"game": "terraria", "asset": "Images/Acc_Back_1.xnb"})
        print(f"[terraria] Images/Acc_Back_1.xnb body={img['body']}")
        sample = Path(__file__).parent / "terraria_quick_respawn.xmod.json"

    if sample.exists():
        pkg = json.loads(sample.read_text(encoding="utf-8"))
        vr = api_post("/api/mods/verify", pkg, {"game": game})
        print(
            f"[verify] {vr['id']} OK -> {len(vr['il_sites'])} IL site(s), "
            f"{len(vr['xnb_assets_verified'])} XNB asset(s)"
        )


if __name__ == "__main__":
    main()
