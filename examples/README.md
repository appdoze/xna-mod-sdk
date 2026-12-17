# Example `.xmod.json` Mods & Companion Scripts

All `.xmod.json` packages below are 100% open-source declarative recipes verified directly against real **Terraria 1.4.5.x** (`Terraria.exe`) and **Stardew Valley 1.6.x** (`Stardew Valley.dll` & `Content/**/*.xnb`) installations.

## Terraria Configurable CIL Mods

| File | Mod ID | What It Does | Configurable Options |
|---|---|---|---|
| `terraria_extra_accessory_slots.xmod.json` | `ter.extra-accessory-slots` | Unlocks Demon Heart / Master Mode extra accessory slots | `extra_slots` (`0..2`) |
| `terraria_quick_respawn.xmod.json` | `ter.quick-respawn` | Reduces death respawn delay (`Terraria.Player::GetRespawnTime`) | `respawn_ticks` (`0..1800`, default `60` = 1s) |
| `terraria_qol_bundle.xmod.json` | `ter.qol-bundle` | Removes Mana Sickness, accelerates Tax Collector, adds Wind Immunity | `mana_sick_ticks`, `tax_rate_ticks`, `wind_push_enabled` |
| `terraria_infinite_consumables.xmod.json` | `ter.infinite-consumables` | Prevents potions & consumables from depleting on use | `consume_items` (`true`/`false`) |

All 4 Terraria mods target distinct CIL sites and can be installed **simultaneously** with zero conflicts!

## Stardew Valley Layered XNB & CIL Mods

| File | Mod ID | What It Does | Features Demonstrated |
|---|---|---|---|
| `stardew_speed_and_stamina.xmod.json` | `sdv.speed-and-stamina` | Boosts walk/sprint speed & Max Stamina cap (`StardewValley.Farmer`) | `const_f32` + `return_i32` bound to config sliders |
| `stardew_wallet_unlocker.xmod.json` | `sdv.wallet-unlocker` | Unlocks Key to the Town, Skull/Rusty Key, Club Card, Special Charm, Dwarvish Guide & Magnifying Glass | 7 verified `return_bool` CIL patches |
| `stardew_custom_achievements.xmod.json` | `sdv.custom-achievements-pack` | Adds custom achievement `#900` into `Data/Achievements.xnb` | LZX XNB decode + `i18n` (`en`/`es`) + `config` |
| `stardew_layered_ui_addon.xmod.json` | `sdv.layered-ui-addon` | Depends on `sdv.custom-achievements-pack`, layers achievement `#901` into `Data/Achievements.xnb` & edits `Strings/UI.xnb` | SemVer dependency + multi-mod XNB layering + `i18n` (`en`/`es`/`ja`) |

## Companion API Scripts

Start the local server (`xna-mod-api serve --port 7890`) and run:
```bash
python examples/companion_explorer.py stardew
python examples/companion_explorer.py terraria
node examples/companion_explorer.mjs terraria
node examples/companion_explorer.mjs stardew
```
