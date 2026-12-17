using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using Microsoft.Xna.Framework;
using Terraria;
using Terraria.GameContent.Bestiary;
using Terraria.GameContent.Creative;
using Terraria.GameContent.Events;
using Terraria.ID;
using Terraria.IO;
using Terraria.Localization;
using Terraria.Social;

namespace TerrariaSaveBuilder
{
    internal static class Program
    {
        private static string _terrariaDir = @"C:\SteamLibrary\Steam\steamapps\common\Terraria";
        private static Assembly _serverAsm;

        public static int Main(string[] args)
        {
            string playerName = "Zenith100";
            string worldName = "Zenith_100pct";
            string sizeName = "medium";
            string diffName = "master";
            string evilName = "crimson";
            bool skipWorld = false;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--game-dir" && i + 1 < args.Length) _terrariaDir = args[++i];
                else if (args[i] == "--player" && i + 1 < args.Length) playerName = args[++i];
                else if (args[i] == "--world" && i + 1 < args.Length) worldName = args[++i];
                else if (args[i] == "--size" && i + 1 < args.Length) sizeName = args[++i].ToLowerInvariant();
                else if (args[i] == "--difficulty" && i + 1 < args.Length) diffName = args[++i].ToLowerInvariant();
                else if (args[i] == "--evil" && i + 1 < args.Length) evilName = args[++i].ToLowerInvariant();
                else if (args[i] == "--skip-world") skipWorld = true;
            }

            string serverExe = Path.Combine(_terrariaDir, "TerrariaServer.exe");
            if (!File.Exists(serverExe))
            {
                Console.Error.WriteLine("TerrariaServer.exe not found at: " + serverExe);
                return 1;
            }

            Environment.CurrentDirectory = _terrariaDir;
            Thread.CurrentThread.CurrentCulture = CultureInfo.InvariantCulture;

            AppDomain.CurrentDomain.AssemblyResolve += ResolveTerrariaAssembly;
            _serverAsm = Assembly.LoadFrom(serverExe);

            try
            {
                Builder.InitSavePath();
                return Builder.RunInsideTerraria(playerName, worldName, sizeName, diffName, evilName, skipWorld);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("FATAL ERROR:\n" + ex);
                return 2;
            }
        }

        private static Assembly ResolveTerrariaAssembly(object sender, ResolveEventArgs args)
        {
            string shortName = new AssemblyName(args.Name).Name;
            if (string.Equals(shortName, "TerrariaServer", StringComparison.OrdinalIgnoreCase))
                return _serverAsm ?? (_serverAsm = Assembly.LoadFrom(Path.Combine(_terrariaDir, "TerrariaServer.exe")));

            if (_serverAsm != null)
            {
                string suffix = "." + shortName + ".dll";
                string resName = _serverAsm.GetManifestResourceNames()
                    .FirstOrDefault(r => r.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
                if (resName != null)
                {
                    using (Stream s = _serverAsm.GetManifestResourceStream(resName))
                    {
                        if (s != null)
                        {
                            byte[] raw = new byte[s.Length];
                            s.Read(raw, 0, raw.Length);
                            return Assembly.Load(raw);
                        }
                    }
                }
            }

            string disk = Path.Combine(_terrariaDir, shortName + ".dll");
            return File.Exists(disk) ? Assembly.LoadFrom(disk) : null;
        }
    }

    internal static class Builder
    {
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static void InitSavePath()
        {
            Terraria.Program.SavePath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                "My Games",
                "Terraria");
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        public static int RunInsideTerraria(
            string playerName,
            string worldName,
            string sizeName,
            string diffName,
            string evilName,
            bool skipWorld)
        {
            Console.WriteLine("[1/6] Booting Terraria 1.4.5.x headless engine (TerrariaServer.exe)...");
            Main.dedServ = true;
            LanguageManager.Instance.SetLanguage(GameCulture.DefaultCulture);

            var main = new HeadlessMain();
            Lang.InitializeLegacyLocalization();
            SocialAPI.Initialize(SocialMode.None);
            main.InitHeadless();

            Console.WriteLine("    - Engine initialized. SavePath = " + Main.SavePath);
            Console.WriteLine("    - Bestiary entries loaded = " + Main.BestiaryDB.Entries.Count);

            // ---------------------------------------------------------------
            // WORLD GENERATION (100% From Scratch via Terraria's WorldGen)
            // ---------------------------------------------------------------
            string worldPath = skipWorld
                ? Path.Combine(Main.WorldPath, worldName + ".wld")
                : Main.GetWorldPathFromName(worldName, false);
            if (!skipWorld)
            {
            Console.WriteLine("[2/6] Generating brand-new " + sizeName + " " + diffName + " world '" + worldName + "' via WorldGen...");

            if (sizeName == "small") { Main.maxTilesX = 4200; Main.maxTilesY = 1200; }
            else if (sizeName == "large") { Main.maxTilesX = 8400; Main.maxTilesY = 2400; }
            else { Main.maxTilesX = 6400; Main.maxTilesY = 1800; }

            int gameMode = 2; // Master
            if (diffName == "classic") gameMode = 0;
            else if (diffName == "expert") gameMode = 1;
            else if (diffName == "journey") gameMode = 3;

            Main.GameMode = gameMode;
            Main.worldName = worldName;
            if (evilName == "corruption") WorldGen.WorldGenParam_Evil = 0;
            else if (evilName == "crimson") WorldGen.WorldGenParam_Evil = 1;
            else WorldGen.WorldGenParam_Evil = -1;

            Main.ActiveWorldFileData = WorldFile.CreateMetadata(worldName, false, gameMode);
            Main.ActiveWorldFileData.SetWorldSize(Main.maxTilesX, Main.maxTilesY);

            WorldGen.CreateNewWorld().Wait();

            Console.WriteLine("[3/6] Converting world to Hardmode & unlocking all 100% progression + Bestiary...");
            // Run Terraria's official Hardmode biome/V-stripe generator synchronously!
            Main.hardMode = true;
            MethodInfo initHardmode = typeof(WorldGen).GetMethod(
                "initializeHardMode",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
            if (initHardmode != null)
            {
                initHardmode.Invoke(null, null);
                Console.WriteLine("    - Hardmode Hallow + Evil V-stripes generated cleanly!");
            }

            // Ensure Hardmode ore tiers are blessed
            if (WorldGen.SavedOreTiers.Cobalt <= 0) WorldGen.SavedOreTiers.Cobalt = TileID.Palladium;
            if (WorldGen.SavedOreTiers.Mythril <= 0) WorldGen.SavedOreTiers.Mythril = TileID.Orichalcum;
            if (WorldGen.SavedOreTiers.Adamantite <= 0) WorldGen.SavedOreTiers.Adamantite = TileID.Titanium;
            WorldGen.shadowOrbSmashed = true;
            WorldGen.altarCount = Math.Max(WorldGen.altarCount, 3);

            // Unlock ALL bosses, events, invasions, NPCs, Town Pets, Town Slimes & permanent world books!
            NPC.downedSlimeKing = true;
            NPC.downedBoss1 = true;
            NPC.downedBoss2 = true;
            NPC.downedBoss3 = true;
            NPC.downedQueenBee = true;
            NPC.downedDeerclops = true;
            NPC.downedQueenSlime = true;
            NPC.downedMechBoss1 = true;
            NPC.downedMechBoss2 = true;
            NPC.downedMechBoss3 = true;
            NPC.downedMechBossAny = true;
            NPC.downedPlantBoss = true;
            NPC.downedGolemBoss = true;
            NPC.downedFishron = true;
            NPC.downedEmpressOfLight = true;
            NPC.downedAncientCultist = true;
            NPC.downedMoonlord = true;

            NPC.downedGoblins = true;
            NPC.downedClown = true;
            NPC.downedFrost = true;
            NPC.downedPirates = true;
            NPC.downedMartians = true;
            NPC.downedHalloweenTree = true;
            NPC.downedHalloweenKing = true;
            NPC.downedChristmasTree = true;
            NPC.downedChristmasSantank = true;
            NPC.downedChristmasIceQueen = true;
            NPC.downedTowerSolar = true;
            NPC.downedTowerVortex = true;
            NPC.downedTowerNebula = true;
            NPC.downedTowerStardust = true;
            DD2Event.DownedInvasionT1 = true;
            DD2Event.DownedInvasionT2 = true;
            DD2Event.DownedInvasionT3 = true;

            // Keep Lunar Pillars inactive so the player spawns in a peaceful daytime world
            NPC.LunarApocalypseIsUp = false;
            NPC.TowerActiveSolar = false;
            NPC.TowerActiveVortex = false;
            NPC.TowerActiveNebula = false;
            NPC.TowerActiveStardust = false;
            Main.dayTime = true;
            Main.time = 13500.0; // crisp mid-morning!

            // All rescueable & unlockable Town NPCs, Town Pets & Town Slimes
            NPC.savedGoblin = true;
            NPC.savedWizard = true;
            NPC.savedMech = true;
            NPC.savedStylist = true;
            NPC.savedAngler = true;
            NPC.savedTaxCollector = true;
            NPC.savedBartender = true;
            NPC.savedGolfer = true;

            NPC.boughtCat = true;
            NPC.boughtDog = true;
            NPC.boughtBunny = true;

            NPC.unlockedMerchantSpawn = true;
            NPC.unlockedDemolitionistSpawn = true;
            NPC.unlockedPartyGirlSpawn = true;
            NPC.unlockedDyeTraderSpawn = true;
            NPC.unlockedTruffleSpawn = true;
            NPC.unlockedArmsDealerSpawn = true;
            NPC.unlockedNurseSpawn = true;
            NPC.unlockedPrincessSpawn = true;

            NPC.unlockedSlimeBlueSpawn = true;
            NPC.unlockedSlimeGreenSpawn = true;
            NPC.unlockedSlimeOldSpawn = true;
            NPC.unlockedSlimePurpleSpawn = true;
            NPC.unlockedSlimeRainbowSpawn = true;
            NPC.unlockedSlimeRedSpawn = true;
            NPC.unlockedSlimeYellowSpawn = true;
            NPC.unlockedSlimeCopperSpawn = true;

            NPC.combatBookWasUsed = true;
            NPC.combatBookVolumeTwoWasUsed = true;
            NPC.peddlersSatchelWasUsed = true;

            // 100% Bestiary Complete!
            int bestiaryUnlocked = 0;
            foreach (var kv in ContentSamples.NpcBestiaryCreditIdsByNpcNetIds)
            {
                string persistentId = kv.Value;
                if (string.IsNullOrEmpty(persistentId)) continue;
                Main.BestiaryTracker.Kills.SetKillCountDirectly(persistentId, 50);
                Main.BestiaryTracker.Sights.SetWasSeenDirectly(persistentId);
                Main.BestiaryTracker.Chats.SetWasChatWithDirectly(persistentId);
                bestiaryUnlocked++;
            }
            var report = Main.GetBestiaryProgressReport();
            Console.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "    - Bestiary Progress = {0:F2}% ({1}/{2} entries, {3} credit IDs unlocked)",
                report.CompletionPercent * 100f,
                report.CompletionAmountTotal,
                report.EntriesTotal,
                bestiaryUnlocked));

            // Keep metadata flags aligned with 100% state
            Main.ActiveWorldFileData.IsHardMode = true;
            Main.ActiveWorldFileData.DefeatedMoonlord = true;

            Console.WriteLine("[4/6] Saving world via WorldFile.SaveWorld() & verifying round-trip load...");
            WorldFile.SaveWorld(false, false);

            worldPath = Main.ActiveWorldFileData.Path;
            WorldFileData loadedWorldMeta = WorldFile.GetAllMetadata(worldPath, false);
            if (loadedWorldMeta == null || !loadedWorldMeta.IsValid)
                throw new InvalidOperationException("WorldFile metadata verification failed for " + worldPath);

            WorldFile.LoadWorld();
            var verifyBestiary = Main.GetBestiaryProgressReport();
            Console.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "    - Verified World '{0}' ({1:N0} bytes): {2}x{3}, GameMode={4}, HardMode={5}, MoonLord={6}, Bestiary={7:F2}%",
                loadedWorldMeta.Name,
                new FileInfo(worldPath).Length,
                loadedWorldMeta.WorldSizeX,
                loadedWorldMeta.WorldSizeY,
                loadedWorldMeta.GameMode,
                Main.hardMode,
                NPC.downedMoonlord,
                verifyBestiary.CompletionPercent * 100f));
            }
            else
            {
                Console.WriteLine("[2-4/6] Skipping world generation (--skip-world); verifying existing world...");
                WorldFileData loadedWorldMeta = WorldFile.GetAllMetadata(worldPath, false);
                if (loadedWorldMeta == null || !loadedWorldMeta.IsValid)
                    throw new InvalidOperationException("WorldFile metadata verification failed for " + worldPath);
                Console.WriteLine(string.Format(
                    CultureInfo.InvariantCulture,
                    "    - Verified existing World '{0}' ({1:N0} bytes): {2}x{3}, GameMode={4}, HardMode={5}, MoonLord={6}",
                    loadedWorldMeta.Name,
                    new FileInfo(worldPath).Length,
                    loadedWorldMeta.WorldSizeX,
                    loadedWorldMeta.WorldSizeY,
                    loadedWorldMeta.GameMode,
                    loadedWorldMeta.IsHardMode,
                    loadedWorldMeta.DefeatedMoonlord));
            }

            // ---------------------------------------------------------------
            // PLAYER GENERATION (100% From Scratch via Terraria.Player)
            // ---------------------------------------------------------------
            Console.WriteLine("[5/6] Building brand-new 100% Hero Player '" + playerName + "' from scratch...");
            Player p = new Player();
            p.name = playerName;
            p.difficulty = 0; // Classic: playable in Classic, Expert & Master worlds!
            p.skinVariant = 0;
            p.hair = 0;
            p.hairColor = new Color(90, 52, 26);
            p.skinColor = new Color(255, 198, 160);
            p.eyeColor = new Color(55, 120, 210);
            p.shirtColor = new Color(175, 45, 45);
            p.underShirtColor = new Color(40, 40, 50);
            p.pantsColor = new Color(48, 66, 118);
            p.shoeColor = new Color(64, 44, 30);

            // Max Health, Mana & Permanent Consumable Upgrades
            p.statLife = 500;
            p.statLifeMax = 500;
            p.statLifeMax2 = 500;
            p.statMana = 200;
            p.statManaMax = 200;
            p.statManaMax2 = 200;

            p.extraAccessory = true;
            p.unlockedBiomeTorches = true;
            p.UsingBiomeTorches = true;
            p.ateArtisanBread = true;
            p.usedAegisCrystal = true;
            p.usedAegisFruit = true;
            p.usedArcaneCrystal = true;
            p.usedGalaxyPearl = true;
            p.usedGummyWorm = true;
            p.usedAmbrosia = true;
            p.downedDD2EventAnyDifficulty = true;
            p.anglerQuestsFinished = 200;
            p.taxMoney = 99999999;

            // Loadout 1 (Active): Melee / Zenith God Mode (Solar Flare + 7 Reforged Accessories)
            SetEquip(p.armor, 0, ItemID.SolarFlareHelmet, 0);
            SetEquip(p.armor, 1, ItemID.SolarFlareBreastplate, 0);
            SetEquip(p.armor, 2, ItemID.SolarFlareLeggings, 0);
            SetEquip(p.armor, 3, ItemID.LongRainbowTrailWings, PrefixID.Menacing); // Celestial Starboard
            SetEquip(p.armor, 4, ItemID.TerrasparkBoots, PrefixID.Warding);
            SetEquip(p.armor, 5, ItemID.AnkhShield, PrefixID.Warding);
            SetEquip(p.armor, 6, ItemID.CelestialShell, PrefixID.Menacing);
            SetEquip(p.armor, 7, ItemID.EmpressFlightBooster, PrefixID.Menacing); // Soaring Insignia
            SetEquip(p.armor, 8, ItemID.FireGauntlet, PrefixID.Menacing);
            SetEquip(p.armor, 9, ItemID.MasterNinjaGear, PrefixID.Warding);

            // Loadout 2 (F2): Mage (Nebula Armor + Mage Accessories)
            if (p.Loadouts != null && p.Loadouts.Length >= 3)
            {
                SetEquip(p.Loadouts[1].Armor, 0, ItemID.NebulaHelmet, 0);
                SetEquip(p.Loadouts[1].Armor, 1, ItemID.NebulaBreastplate, 0);
                SetEquip(p.Loadouts[1].Armor, 2, ItemID.NebulaLeggings, 0);
                SetEquip(p.Loadouts[1].Armor, 3, ItemID.LongRainbowTrailWings, PrefixID.Menacing);
                SetEquip(p.Loadouts[1].Armor, 4, ItemID.TerrasparkBoots, PrefixID.Warding);
                SetEquip(p.Loadouts[1].Armor, 5, ItemID.EmpressFlightBooster, PrefixID.Menacing);
                SetEquip(p.Loadouts[1].Armor, 6, ItemID.ManaCloak, PrefixID.Menacing);
                SetEquip(p.Loadouts[1].Armor, 7, ItemID.CelestialEmblem, PrefixID.Menacing);
                SetEquip(p.Loadouts[1].Armor, 8, ItemID.SorcererEmblem, PrefixID.Menacing);
                SetEquip(p.Loadouts[1].Armor, 9, ItemID.DestroyerEmblem, PrefixID.Menacing);

                // Loadout 3 (F3): Summoner (Stardust Armor + Summoner Accessories)
                SetEquip(p.Loadouts[2].Armor, 0, ItemID.StardustHelmet, 0);
                SetEquip(p.Loadouts[2].Armor, 1, ItemID.StardustBreastplate, 0);
                SetEquip(p.Loadouts[2].Armor, 2, ItemID.StardustLeggings, 0);
                SetEquip(p.Loadouts[2].Armor, 3, ItemID.LongRainbowTrailWings, PrefixID.Menacing);
                SetEquip(p.Loadouts[2].Armor, 4, ItemID.TerrasparkBoots, PrefixID.Warding);
                SetEquip(p.Loadouts[2].Armor, 5, ItemID.EmpressFlightBooster, PrefixID.Menacing);
                SetEquip(p.Loadouts[2].Armor, 6, ItemID.PapyrusScarab, PrefixID.Menacing);
                SetEquip(p.Loadouts[2].Armor, 7, ItemID.NecromanticScroll, PrefixID.Menacing);
                SetEquip(p.Loadouts[2].Armor, 8, ItemID.PygmyNecklace, PrefixID.Menacing);
                SetEquip(p.Loadouts[2].Armor, 9, ItemID.SummonerEmblem, PrefixID.Menacing);
            }

            // Misc Equips: Pet, Light Pet, Minecart, Mount, Grappling Hook
            SetEquip(p.miscEquips, 0, ItemID.CompanionCube, 0);
            SetEquip(p.miscEquips, 1, ItemID.SuspiciousLookingTentacle, 0);
            SetEquip(p.miscEquips, 2, ItemID.MeowmereMinecart, 0);
            SetEquip(p.miscEquips, 3, ItemID.DrillContainmentUnit, 0);
            SetEquip(p.miscEquips, 4, ItemID.QueenSlimeHook, 0); // Hook of Dissonance

            // Hotbar (Slots 0..9): Ultimate Weapons & Mobility/Utility
            SetInv(p.inventory, 0, ItemID.Zenith, 1, PrefixID.Legendary, true);
            SetInv(p.inventory, 1, ItemID.LastPrism, 1, PrefixID.Mythical, true);
            SetInv(p.inventory, 2, ItemID.SDMG, 1, PrefixID.Unreal, true);
            SetInv(p.inventory, 3, ItemID.EmpressBlade, 1, PrefixID.Ruthless, true); // Terraprisma
            SetInv(p.inventory, 4, ItemID.SolarFlarePickaxe, 1, PrefixID.Legendary, true);
            SetInv(p.inventory, 5, ItemID.RodOfHarmony, 1, 0, true);
            SetInv(p.inventory, 6, ItemID.Shellphone, 1, 0, true);
            SetInv(p.inventory, 7, ItemID.Clentaminator2, 1, 0, true); // Terraformer
            SetInv(p.inventory, 8, ItemID.VoidLens, 1, 0, true);       // Void Bag
            SetInv(p.inventory, 9, ItemID.MoneyTrough, 1, 0, true);

            // Backpack (Row 2..4): Best Utility Tools, Buckets, Potions & Ammo
            SetInv(p.inventory, 10, ItemID.BottomlessShimmerBucket, 1, 0, false);
            SetInv(p.inventory, 11, ItemID.BottomlessBucket, 1, 0, false);
            SetInv(p.inventory, 12, ItemID.BottomlessLavaBucket, 1, 0, false);
            SetInv(p.inventory, 13, ItemID.BottomlessHoneyBucket, 1, 0, false);
            SetInv(p.inventory, 14, ItemID.GoldenFishingRod, 1, 0, false);
            SetInv(p.inventory, 15, ItemID.GoldenBugNet, 1, 0, false);
            SetInv(p.inventory, 16, ItemID.LavaproofTackleBag, 1, PrefixID.Warding, false);
            SetInv(p.inventory, 17, ItemID.HandOfCreation, 1, PrefixID.Warding, false);
            SetInv(p.inventory, 18, ItemID.WireKite, 1, 0, false); // The Grand Design
            SetInv(p.inventory, 19, ItemID.TeleportationPylonVictory, 1, 0, false); // Universal Pylon

            SetInv(p.inventory, 20, ItemID.SuperHealingPotion, 999, 0, false);
            SetInv(p.inventory, 21, ItemID.SuperManaPotion, 999, 0, false);
            SetInv(p.inventory, 22, ItemID.GreenSolution, 9999, 0, false);
            SetInv(p.inventory, 23, ItemID.MasterBait, 999, 0, false);
            SetInv(p.inventory, 24, ItemID.GoldenDelight, 99, 0, false);
            SetInv(p.inventory, 25, ItemID.PotionOfReturn, 99, 0, false);
            SetInv(p.inventory, 26, ItemID.WormholePotion, 99, 0, false);
            SetInv(p.inventory, 27, ItemID.EndlessMusketPouch, 1, 0, false);
            SetInv(p.inventory, 28, ItemID.EndlessQuiver, 1, 0, false);

            // Coins & Ammo slots (50..57)
            SetInv(p.inventory, 50, ItemID.PlatinumCoin, 9999, 0, false);
            SetInv(p.inventory, 54, ItemID.MoonlordBullet, 9999, 0, false); // Luminite Bullet
            SetInv(p.inventory, 55, ItemID.MoonlordArrow, 9999, 0, false);  // Luminite Arrow

            // Piggy Bank (accessible anytime via Money Trough): All 8 Biome Pylons + Boss/Event Summons!
            SetInv(p.bank.item, 0,  ItemID.TeleportationPylonPurity, 1, 0, false);
            SetInv(p.bank.item, 1,  ItemID.TeleportationPylonUnderground, 1, 0, false);
            SetInv(p.bank.item, 2,  ItemID.TeleportationPylonDesert, 1, 0, false);
            SetInv(p.bank.item, 3,  ItemID.TeleportationPylonJungle, 1, 0, false);
            SetInv(p.bank.item, 4,  ItemID.TeleportationPylonOcean, 1, 0, false);
            SetInv(p.bank.item, 5,  ItemID.TeleportationPylonSnow, 1, 0, false);
            SetInv(p.bank.item, 6,  ItemID.TeleportationPylonHallow, 1, 0, false);
            SetInv(p.bank.item, 7,  ItemID.TeleportationPylonMushroom, 1, 0, false);
            SetInv(p.bank.item, 8,  ItemID.CelestialSigil, 20, 0, false);
            SetInv(p.bank.item, 9,  ItemID.TruffleWorm, 20, 0, false);
            SetInv(p.bank.item, 10, ItemID.EmpressButterfly, 20, 0, false);
            SetInv(p.bank.item, 11, ItemID.LihzahrdPowerCell, 20, 0, false);
            SetInv(p.bank.item, 12, ItemID.MechanicalEye, 20, 0, false);
            SetInv(p.bank.item, 13, ItemID.MechanicalWorm, 20, 0, false);
            SetInv(p.bank.item, 14, ItemID.MechanicalSkull, 20, 0, false);
            SetInv(p.bank.item, 15, ItemID.PumpkinMoonMedallion, 20, 0, false);
            SetInv(p.bank.item, 16, ItemID.NaughtyPresent, 20, 0, false);
            SetInv(p.bank.item, 17, ItemID.PirateMap, 20, 0, false);
            SetInv(p.bank.item, 18, ItemID.SolarTablet, 20, 0, false);
            SetInv(p.bank.item, 19, ItemID.QueenSlimeCrystal, 20, 0, false);
            SetInv(p.bank.item, 20, ItemID.DeerThing, 20, 0, false);

            // Unlock 100% Journey Research entries on the player too!
            int researchUnlocked = 0;
            foreach (var kv in CreativeItemSacrificesCatalog.Instance.SacrificeCountNeededByItemId)
            {
                string persistentId;
                if (ContentSamples.ItemPersistentIdsByNetIds.TryGetValue(kv.Key, out persistentId) &&
                    !string.IsNullOrEmpty(persistentId))
                {
                    p.creativeTracker.ItemSacrifices.SetSacrificeCountDirectly(persistentId, kv.Value);
                    researchUnlocked++;
                }
            }
            Console.WriteLine("    - Research entries unlocked = " + researchUnlocked);

            Console.WriteLine("[6/6] Saving player via Player.InternalSavePlayerFile() & verifying round-trip load...");
            Directory.CreateDirectory(Main.PlayerPath);
            string plrPath = Main.GetPlayerPathFromName(playerName, false);
            PlayerFileData pfd = new PlayerFileData(plrPath, false);
            pfd.Name = p.name;
            pfd.Player = p;
            pfd.Metadata = FileMetadata.FromCurrentSettings(FileType.Player);
            pfd.SetPlayTime(TimeSpan.FromHours(100));

            MethodInfo internalSave = typeof(Player).GetMethod(
                "InternalSavePlayerFile",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
            if (internalSave == null)
                throw new MissingMethodException("Terraria.Player.InternalSavePlayerFile not found");
            internalSave.Invoke(null, new object[] { pfd });

            PlayerFileData reloaded = Player.LoadPlayer(plrPath, false);
            if (reloaded == null || reloaded.Player == null || reloaded.Player.name != playerName)
                throw new InvalidOperationException("Player round-trip load verification failed for " + plrPath);

            Console.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "    - Verified Player '{0}' ({1:N0} bytes): HP={2}/{3}, Mana={4}/{5}, Angler={6}, Slot0='{7}', ExtraAcc={8}, ZenithResearched={9} ({10} items)",
                reloaded.Player.name,
                new FileInfo(plrPath).Length,
                reloaded.Player.statLife,
                reloaded.Player.statLifeMax,
                reloaded.Player.statMana,
                reloaded.Player.statManaMax,
                reloaded.Player.anglerQuestsFinished,
                reloaded.Player.inventory[0].Name,
                reloaded.Player.extraAccessory,
                reloaded.Player.creativeTracker.ItemSacrifices.IsFullyResearched(ItemID.Zenith),
                researchUnlocked));

            Console.WriteLine("SUCCESS!");
            Console.WriteLine("  Player: " + plrPath);
            Console.WriteLine("  World:  " + worldPath);
            return 0;
        }

        private static void SetEquip(Item[] arr, int slot, int itemId, int prefix)
        {
            if (arr == null || slot < 0 || slot >= arr.Length) return;
            Item it = new Item();
            it.SetDefaults(itemId);
            if (prefix > 0) it.Prefix(prefix);
            arr[slot] = it;
        }

        private static void SetInv(Item[] arr, int slot, int itemId, int stack, int prefix, bool fav)
        {
            if (arr == null || slot < 0 || slot >= arr.Length) return;
            Item it = new Item();
            it.SetDefaults(itemId);
            if (prefix > 0) it.Prefix(prefix);
            it.stack = Math.Min(stack, it.maxStack > 0 ? it.maxStack : stack);
            it.favorited = fav;
            arr[slot] = it;
        }

        private sealed class HeadlessMain : Main
        {
            public void InitHeadless()
            {
                base.Initialize();
            }
        }
    }
}
