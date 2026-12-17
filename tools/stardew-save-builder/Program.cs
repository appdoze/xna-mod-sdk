using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using Microsoft.Xna.Framework;
using StardewValley;
using StardewValley.Buildings;
using StardewValley.Constants;
using StardewValley.Extensions;
using StardewValley.Locations;
using StardewValley.Objects;
using StardewValley.Objects.Trinkets;
using StardewValley.SDKs;
using StardewValley.Tools;

namespace StardewSaveBuilder;

internal static class Program
{
    private static string _stardewDir = @"C:\SteamLibrary\Steam\steamapps\common\Stardew Valley";

    public static int Main(string[] args)
    {
        string farmerName = "Perfection";
        string farmName = "Summit";
        string favoriteThing = "Stardrops";
        int farmType = 0; // 0 = Standard Farm

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--game-dir" when i + 1 < args.Length:
                    _stardewDir = args[++i];
                    break;
                case "--farmer" when i + 1 < args.Length:
                    farmerName = args[++i];
                    break;
                case "--farm" when i + 1 < args.Length:
                    farmName = args[++i];
                    break;
                case "--favorite" when i + 1 < args.Length:
                    favoriteThing = args[++i];
                    break;
                case "--farm-type" when i + 1 < args.Length:
                    farmType = int.Parse(args[++i], CultureInfo.InvariantCulture);
                    break;
            }
        }

        if (!Directory.Exists(_stardewDir))
        {
            Console.Error.WriteLine($"Stardew Valley directory not found: {_stardewDir}");
            return 1;
        }

        // Resolve all managed & native libraries directly from the Stardew Valley install directory.
        AssemblyLoadContext.Default.Resolving += (ctx, name) =>
        {
            string candidate = Path.Combine(_stardewDir, name.Name + ".dll");
            return File.Exists(candidate) ? ctx.LoadFromAssemblyPath(candidate) : null;
        };
        AssemblyLoadContext.Default.ResolvingUnmanagedDll += (_, unmanagedName) =>
        {
            string baseName = unmanagedName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                ? unmanagedName
                : unmanagedName + ".dll";
            string candidate = Path.Combine(_stardewDir, baseName);
            if (File.Exists(candidate) && NativeLibrary.TryLoad(candidate, out IntPtr handle))
                return handle;
            return IntPtr.Zero;
        };

        Environment.CurrentDirectory = _stardewDir;
        Thread.CurrentThread.CurrentCulture = CultureInfo.InvariantCulture;

        return RunInsideEngine(farmerName, farmName, favoriteThing, farmType);
    }

    private static int RunInsideEngine(string farmerName, string farmName, string favoriteThing, int farmType)
    {
        // Use NullSDKHelper so Steam isn't launched or spammed during offline save generation.
        var sdkField = typeof(StardewValley.Program).GetField("_sdk", BindingFlags.Static | BindingFlags.NonPublic);
        sdkField?.SetValue(null, new NullSDKHelper());

        using var runner = new SaveBuilderRunner(_stardewDir, farmerName, farmName, favoriteThing, farmType);
        GameRunner.instance = runner;
        runner.Run();

        if (runner.FatalError != null)
        {
            Console.Error.WriteLine("ERROR: " + runner.FatalError);
            return 2;
        }

        return 0;
    }
}

internal sealed class SaveBuilderRunner : GameRunner
{
    private readonly string _stardewDir;
    private readonly string _farmerName;
    private readonly string _farmName;
    private readonly string _favoriteThing;
    private readonly int _farmType;
    private bool _built;

    public Exception FatalError { get; private set; }

    public SaveBuilderRunner(string stardewDir, string farmerName, string farmName, string favoriteThing, int farmType)
    {
        _stardewDir = stardewDir;
        _farmerName = farmerName;
        _farmName = farmName;
        _favoriteThing = favoriteThing;
        _farmType = farmType;
        Content.RootDirectory = Path.Combine(_stardewDir, "Content");
    }

    protected override void Initialize()
    {
        Content.RootDirectory = Path.Combine(_stardewDir, "Content");
        base.Initialize();
    }

    protected override void Update(GameTime gameTime)
    {
        base.Update(gameTime);

        if (_built || Game1.game1 == null || Game1.content == null || Game1.player == null)
            return;

        _built = true;
        try
        {
            BuildFromScratchPerfectionSave();
        }
        catch (Exception ex)
        {
            FatalError = ex;
            Console.WriteLine("FATAL EXCEPTION:\n" + ex);
            Console.Out.Flush();
        }
        finally
        {
            Exit();
        }
    }

    private void BuildFromScratchPerfectionSave()
    {
        Console.WriteLine("[1/9] Configuring brand-new Farmer & initializing canonical 1.6.15 world from game Content...");

        Game1.whichFarm = _farmType;
        Game1.uniqueIDForThisGame = (ulong)Random.Shared.Next(100_000_000, 999_999_999);
        Game1.player.Name = _farmerName;
        Game1.player.displayName = _farmerName;
        Game1.player.farmName.Value = _farmName;
        Game1.player.favoriteThing.Value = _favoriteThing;

        // Clean classic human farmer appearance (zero modded artifacts / no cat mask)
        Game1.player.changeGender(true); // Male classic sprite; customizable anytime at Wizard's Shrine
        Game1.player.changeSkinColor(0, force: true);
        Game1.player.changeHairStyle(0);
        Game1.player.changeHairColor(new Color(92, 54, 28));
        Game1.player.changeEyeColor(new Color(45, 110, 170));
        Game1.player.changeAccessory(-1);
        Game1.player.changeShirt("1000");
        Game1.player.changePantStyle("0");
        Game1.player.changePantsColor(new Color(46, 85, 183));
        Game1.player.hat.Value = null;
        Game1.player.whichPetType = "Cat";
        Game1.player.whichPetBreed = "0";

        // Build all ~50 canonical GameLocations, NPCs, maps, and starting world state from scratch!
        Game1.game1.loadForNewGame(loadedGame: false);
        Game1.gameMode = 3; // playingGameMode

        // Set a clean, crisp Year 3, Spring 1 morning
        Game1.year = 3;
        Game1.season = Season.Spring;
        Game1.dayOfMonth = 1;
        Game1.timeOfDay = 600;
        Game1.stats.DaysPlayed = 225; // Start of Year 3 (2 * 112 + 1)
        Game1.isRaining = false;
        Game1.isLightning = false;
        Game1.isSnowing = false;
        Game1.weatherForTomorrow = Game1.weather_sunny;

        // Ensure Year 2+ and Island villagers exist in the world
        Game1.AddCharacterIfNecessary("Kent", true);
        Game1.AddCharacterIfNecessary("Leo", true);

        Console.WriteLine("[2/9] Upgrading FarmHouse (Level 3 + Cellar) & clearing Farm debris...");
        Game1.player.HouseUpgradeLevel = 3;
        Game1.addNewFarmBuildingMaps();
        var home = Utility.getHomeOfFarmer(Game1.player);
        home.moveObjectsForHouseUpgrade(3);
        home.setMapForUpgradeLevel(3);

        var farm = Game1.getFarm();
        int mapW = farm.map.Layers[0].LayerWidth;
        int mapH = farm.map.Layers[0].LayerHeight;
        farm.removeObjectsAndSpawned(0, 0, mapW, mapH);
        farm.resourceClumps.Clear();
        farm.terrainFeatures.Clear();
        farm.grandpaScore.Value = 4;

        Console.WriteLine("[3/9] Completing Community Center, Greenhouse & Ginger Island...");
        string[] coreMailFlags =
        {
            // Community Center (all 6 rooms + completed)
            "ccCraftsRoom", "ccVault", "ccFishTank", "ccBoilerRoom", "ccPantry", "ccBulletin",
            "ccIsComplete", "canReadJunimoText", "wizardJunimoNote", "seenJunimoNote",
            // All 7 Stardrops
            "CF_Fair", "CF_Fish", "CF_Sewer", "CF_Mines", "CF_Spouse", "CF_Statue", "museumComplete",
            // Progression unlocks (Mines, Skull Cavern, Sewer, Desert, Guild, Grandpa, Golden Scythe)
            "guildMember", "skullCave", "landslideDone", "gotGoldenScythe", "grandpaShrine",
            "qiSnakeMilk", "qiCave", "hasVisitedLocation_IslandSouth", "hasVisitedLocation_Desert",
            "hasVisitedLocation_Sewer", "hasVisitedLocation_Caldera",
            // Willy's boat + all Ginger Island upgrades
            "willyBackRoomInvitation", "willyBoatFixed", "willyBoatTicketMachine", "willyBoatHull", "willyBoatAnchor",
            "Island_FirstParrot", "Island_Turtle", "Island_Resort",
            "Island_UpgradeBridge", "Island_UpgradeTrader", "Island_UpgradeHouse",
            "Island_UpgradeHouse_Mailbox", "Island_W_Obelisk", "Island_UpgradeParrotPlatform",
            "LeoMoved", "leoMoved", "birdieQuestBegun", "birdieQuestFinished",
            // Mastery cave & key tutorials skipped cleanly
            "MasteryCaveUnlocked", "BackpackTip", "spring_2_1"
        };
        foreach (string flag in coreMailFlags)
            Game1.player.mailReceived.Add(flag);

        // Mark Community Center rooms complete
        var cc = Game1.RequireLocation<CommunityCenter>("CommunityCenter");
        for (int i = 0; i < cc.areasComplete.Count; i++)
        {
            cc.markAreaAsComplete(i);
            cc.areasComplete[i] = true;
        }
        foreach (var bundleKey in cc.bundles.Keys.ToList())
        {
            bool[] arr = cc.bundles[bundleKey];
            for (int j = 0; j < arr.Length; j++) arr[j] = true;
            cc.bundles[bundleKey] = arr;
        }

        // Ginger Island locations + 130/130 Golden Walnuts
        Game1.netWorldState.Value.GoldenWalnutsFound = 130;
        Game1.netWorldState.Value.GoldenWalnuts = 130;
        Game1.netWorldState.Value.ParrotPlatformsUnlocked = true;
        Game1.netWorldState.Value.GoldenCoconutCracked = true;
        Game1.netWorldState.Value.LowestMineLevel = 120;
        Game1.netWorldState.Value.LowestMineLevelForOrder = 120;

        if (Game1.getLocationFromName("IslandSouth") is IslandSouth islandSouth)
        {
            islandSouth.resortRestored.Value = true;
            islandSouth.resortOpenToday.Value = true;
            islandSouth.westernTurtleMoved.Value = true;
        }
        if (Game1.getLocationFromName("IslandNorth") is IslandNorth islandNorth)
        {
            islandNorth.bridgeFixed.Value = true;
            islandNorth.traderActivated.Value = true;
            islandNorth.caveOpened.Value = true;
        }
        if (Game1.getLocationFromName("IslandWest") is IslandWest islandWest)
        {
            islandWest.farmhouseRestored.Value = true;
            islandWest.farmhouseMailbox.Value = true;
            islandWest.farmObelisk.Value = true;
        }

        Console.WriteLine("[4/9] Constructing 4 Obelisks, Gold Clock & Stable on valid Farm tiles...");
        var buildingsToPlace = new (string Id, Vector2 Preferred)[]
        {
            ("Earth Obelisk",  new Vector2(40, 17)),
            ("Water Obelisk",  new Vector2(44, 17)),
            ("Desert Obelisk", new Vector2(48, 17)),
            ("Island Obelisk", new Vector2(52, 17)),
            ("Gold Clock",     new Vector2(56, 17)),
            ("Stable",         new Vector2(52, 11)),
        };

        foreach (var (id, pref) in buildingsToPlace)
        {
            bool placed = TryBuildNear(farm, id, pref, out Vector2 actual, out Building built);
            if (placed && built is Stable stable)
                stable.dayUpdate(1); // Spawn the Horse right inside the Stable!
            Console.WriteLine($"    - {id}: {(placed ? $"built at ({actual.X}, {actual.Y})" : "FAILED")}");
        }

        Console.WriteLine("[5/9] Maxing Farmer skills, professions, 5/5 Masteries, Wallet, Books & Secret Notes...");
        Game1.player.farmingLevel.Value = 10;
        Game1.player.fishingLevel.Value = 10;
        Game1.player.foragingLevel.Value = 10;
        Game1.player.miningLevel.Value = 10;
        Game1.player.combatLevel.Value = 10;
        for (int i = 0; i < Game1.player.experiencePoints.Count; i++)
            Game1.player.experiencePoints[i] = 15000;

        // Top-tier professions (Tiller+Artisan, Fisher+Angler, Gatherer+Botanist, Miner+Prospector, Fighter+Brute)
        int[] professions = { 0, 4, 6, 8, 13, 16, 18, 22, 24, 26 };
        foreach (int prof in professions)
        {
            if (!Game1.player.professions.Contains(prof))
                Game1.player.professions.Add(prof);
        }

        // All 5 Stardew 1.6 Masteries + Trinket slot
        Game1.stats.Set("MasteryExp", 100000);
        Game1.stats.Set("masteryLevelsSpent", 5);
        for (int i = 0; i < 5; i++)
            Game1.stats.Set(StatKeys.Mastery(i), 1);
        Game1.player.stats.Set("trinketSlots", 1);

        // Stamina (508 = 270 base + 7 * 34 stardrops) & Health (200)
        Game1.player.maxStamina.Value = 508;
        Game1.player.Stamina = 508f;
        Game1.player.maxHealth = 200;
        Game1.player.health = 200;
        Game1.player.deepestMineLevel = 120;
        Game1.player.MaxItems = 36;
        Game1.player.Money = 99_999_999;
        Game1.player.totalMoneyEarned = 99_999_999;
        Game1.player.QiGems = 9999;

        // All Special Items / Wallet Items
        Game1.player.hasRustyKey = true;
        Game1.player.hasSkullKey = true;
        Game1.player.hasSpecialCharm = true;
        Game1.player.hasDarkTalisman = true;
        Game1.player.hasMagicInk = true;
        Game1.player.hasClubCard = true;
        Game1.player.canUnderstandDwarves = true;
        Game1.player.hasMagnifyingGlass = true;
        Game1.player.HasTownKey = true;
        Game1.player.eventsSeen.Add("2120303"); // Bear's Knowledge
        Game1.player.eventsSeen.Add("3910979"); // Spring Onion Mastery
        Game1.player.eventsSeen.Add("65");      // Demetrius farm cave
        Game1.player.eventsSeen.Add("1590166"); // Pet adoption

        // All 1.6 Power Books (read stats)
        var powers = DataLoader.Powers(Game1.content);
        foreach (var kv in powers)
        {
            if (kv.Key.StartsWith("Book_", StringComparison.OrdinalIgnoreCase))
            {
                Game1.player.stats.Increment(kv.Key, 1);
            }
        }

        // All Secret Notes & Journal Scraps
        var secretNotes = DataLoader.SecretNotes(Game1.content);
        foreach (int noteId in secretNotes.Keys)
        {
            if (!Game1.player.secretNotesSeen.Contains(noteId))
                Game1.player.secretNotesSeen.Add(noteId);
        }

        Console.WriteLine("[6/9] Populating Shipping, Fish, Cooking, Crafting, Monsters, Museum, Friendships & Achievements...");
        // Cooking recipes (learned)
        foreach (string key in DataLoader.CookingRecipes(Game1.content).Keys)
            Game1.player.cookingRecipes.TryAdd(key, 1);

        // Crafting recipes (learned + crafted)
        foreach (string key in DataLoader.CraftingRecipes(Game1.content).Keys)
            Game1.player.craftingRecipes[key] = 1;

        // Museum reference
        var museum = Game1.RequireLocation<LibraryMuseum>("ArchaeologyHouse");
        int museumDonated = 0;
        int fishCount = 0;
        int shippedCount = 0;

        foreach (var itemData in ItemRegistry.GetObjectTypeDefinition().GetAllData())
        {
            string itemId = itemData.ItemId;

            // Every Fish caught
            if (itemData.ObjectType == "Fish")
            {
                if (!Game1.player.fishCaught.ContainsKey(itemData.QualifiedItemId))
                {
                    Game1.player.fishCaught.Add(itemData.QualifiedItemId, new[] { 5, 30, 0 });
                    fishCount++;
                }
            }

            // Every shippable item shipped
            if (StardewValley.Object.isPotentialBasicShipped(itemId, itemData.Category, itemData.ObjectType))
            {
                Game1.player.basicShipped[itemId] = 10;
                shippedCount++;
            }

            // Every cooking output marked cooked
            if (itemData.Category == StardewValley.Object.CookingCategory)
            {
                Game1.player.recipesCooked[itemId] = 1;
            }

            // Full Museum (all Artifacts & Minerals donated to valid shelf spots!)
            if (LibraryMuseum.IsItemSuitableForDonation(itemId) && !museum.museumPieces.Values.Contains(itemId))
            {
                Vector2 spot = museum.getFreeDonationSpot();
                if (spot != Vector2.Zero)
                {
                    museum.museumPieces.Add(spot, itemId);
                    museumDonated++;
                }
                if (itemData.ObjectType == "Arch")
                    Game1.player.archaeologyFound[itemId] = new[] { 1, 1 };
                else if (itemData.ObjectType == "Minerals")
                    Game1.player.mineralsFound[itemId] = 1;
            }
        }

        // Also ensure every CookingRecipes output ID (in case any has a non-CookingCategory) is in recipesCooked
        foreach (string val in DataLoader.CookingRecipes(Game1.content).Values)
        {
            string[] parts = val.Split('/');
            if (parts.Length > 2)
            {
                string outId = parts[2].Split(' ')[0];
                if (!string.IsNullOrEmpty(outId))
                    Game1.player.recipesCooked[outId] = 1;
            }
        }

        // Monster Eradication Goals: call stats.monsterKilled() just like DefaultHandlers.Perfection!
        foreach (var quest in DataLoader.MonsterSlayerQuests(Game1.content).Values)
        {
            if (quest.Targets != null)
            {
                foreach (string target in quest.Targets)
                {
                    int needed = Math.Max(quest.Count, 500);
                    for (int k = 0; k < needed; k++)
                        Game1.stats.monsterKilled(target);
                }
            }
        }
        foreach (string monsterName in DataLoader.Monsters(Game1.content).Keys)
        {
            if (Game1.stats.getMonstersKilled(monsterName) < 500)
            {
                for (int k = 0; k < 500; k++)
                    Game1.stats.monsterKilled(monsterName);
            }
        }

        // Great Friends: ALL villagers at 10 hearts (2500 pts)
        int friendCount = 0;
        Utility.ForEachVillager(npc =>
        {
            if (!Game1.player.friendshipData.TryGetValue(npc.Name, out Friendship friendship))
            {
                friendship = new Friendship();
                Game1.player.friendshipData.Add(npc.Name, friendship);
            }
            friendship.Points = 2500;
            friendCount++;
            return true;
        });

        // All Achievements unlocked
        foreach (int achId in DataLoader.Achievements(Game1.content).Keys)
        {
            if (!Game1.player.achievements.Contains(achId))
                Game1.player.achievements.Add(achId);
        }

        Console.WriteLine($"    - Shipped: {shippedCount}, Fish: {fishCount}, Museum: {museumDonated}, Friends: {friendCount}");

        Console.WriteLine("[7/9] Equipping endgame gear & stocking clean 36-slot backpack...");
        Game1.player.Items.Clear();
        for (int i = 0; i < 36; i++)
            Game1.player.Items.Add(null);

        void Put(int slot, string qualifiedId, int stack = 1)
        {
            var item = ItemRegistry.Create(qualifiedId, stack, allowNull: true);
            if (item != null && slot < Game1.player.Items.Count)
                Game1.player.Items[slot] = item;
        }

        // Row 1: Ultimate endgame hotbar
        Put(0,  "(W)62");                 // Infinity Blade
        Put(1,  "(T)IridiumPickaxe");     // Iridium Pickaxe
        Put(2,  "(T)IridiumAxe");         // Iridium Axe
        Put(3,  "(T)IridiumHoe");         // Iridium Hoe
        Put(4,  "(T)IridiumWateringCan"); // Iridium Watering Can
        Put(5,  "(T)IridiumScythe");      // Iridium Scythe (1.6 Mastery)
        Put(6,  "(T)AdvancedIridiumRod"); // Advanced Iridium Rod (1.6 Mastery)
        Put(7,  "(T)IridiumPan");         // Iridium Pan
        Put(8,  "(T)ReturnScepter");      // Return Scepter
        Put(9,  "(O)911");                // Horse Flute
        Put(10, "(O)253", 99);            // Triple Shot Espresso x99
        Put(11, "(O)279", 10);            // Magic Rock Candy x10

        // Row 2: Trophy & utility items
        Put(12, "(BC)280");               // Statue of True Perfection
        Put(13, "(BC)127");               // Statue of Endless Fortune
        Put(14, "(BC)272", 2);            // Auto-Petter x2
        Put(15, "(O)74", 50);             // Prismatic Shard x50
        Put(16, "(O)928", 1);             // Golden Egg

        // Equipped Boots, Rings & Trinket
        if (ItemRegistry.Create("(B)853", allowNull: true) is Boots boots)
            Game1.player.Equip(boots, Game1.player.boots);
        if (ItemRegistry.Create("(O)527", allowNull: true) is Ring leftRing)
            Game1.player.Equip(leftRing, Game1.player.leftRing);
        if (ItemRegistry.Create("(O)859", allowNull: true) is Ring rightRing)
            Game1.player.Equip(rightRing, Game1.player.rightRing);
        if (ItemRegistry.Create("(TR)FairyBox", allowNull: true) is Trinket fairy)
        {
            while (Game1.player.trinketItems.Count < 1)
                Game1.player.trinketItems.Add(null);
            Game1.player.trinketItems[0] = fairy;
        }

        // Place Farmer cleanly at their FarmHouse bed spot (morning wake-up state)
        Game1.currentLocation = home;
        Game1.player.currentLocation = home;
        Point bedSpot = home.getBedSpot();
        Game1.player.Position = new Vector2(bedSpot.X * 64, bedSpot.Y * 64);

        Console.WriteLine("[8/9] Verifying Perfection Score via StardewValley.Utility.percentGameComplete()...");
        Game1.player.team.farmPerfect.Value = true;
        Game1.UpdateFarmPerfection();
        float pct = Utility.percentGameComplete();
        int obelisks = Utility.GetObeliskTypesBuilt();
        bool goldClock = Game1.IsBuildingConstructed("Gold Clock");
        bool monstersDone = AdventureGuild.areAllMonsterSlayerQuestsComplete();
        bool stardropsDone = Utility.foundAllStardrops(Game1.player);
        Console.WriteLine($"    - Utility.percentGameComplete() = {pct * 100f:F2}%");
        Console.WriteLine($"    - Shipped={Utility.getFarmerItemsShippedPercent(Game1.player) * 100f:F1}%, " +
                          $"Obelisks={obelisks}/4, GoldClock={goldClock}, Monsters={monstersDone}, " +
                          $"Friends={Utility.getMaxedFriendshipPercent(Game1.player) * 100f:F1}%, " +
                          $"Level={Game1.player.Level}/25, Stardrops={stardropsDone}");
        Console.WriteLine($"    - Cooking={Utility.getCookedRecipesPercent(Game1.player) * 100f:F1}%, " +
                          $"Crafting={Utility.getCraftedRecipesPercent(Game1.player) * 100f:F1}%, " +
                          $"Fish={Utility.getFishCaughtPercent(Game1.player) * 100f:F1}%, " +
                          $"Walnuts={Game1.netWorldState.Value.GoldenWalnutsFound}/130, " +
                          $"FarmPerfect={Game1.player.team.farmPerfect.Value}, Achievements={Game1.player.achievements.Count}");

        if (pct < 0.9999f)
        {
            throw new InvalidOperationException($"Expected 100% Perfection, got {pct * 100f:F2}%!");
        }

        Console.WriteLine("[9/9] Writing canonical save via SaveGame.getSaveEnumerator()...");
        var saveEnum = SaveGame.getSaveEnumerator();
        while (saveEnum.MoveNext())
        {
            // Drain all save phases cleanly to completion
        }

        string folderName = SaveGame.FilterFileName(Game1.player.farmName.Value) + "_" + Game1.uniqueIDForThisGame;
        string saveDir = Path.Combine(StardewValley.Program.GetSavesFolder(), folderName);
        string mainFile = Path.Combine(saveDir, folderName);
        string infoFile = Path.Combine(saveDir, "SaveGameInfo");

        if (!File.Exists(mainFile) || !File.Exists(infoFile))
        {
            throw new FileNotFoundException($"Save files not created at {saveDir}");
        }

        // Round-trip deserialize verification using Stardew Valley's OWN XmlSerializers!
        using (var fs = File.OpenRead(mainFile))
        {
            var loadedSave = (SaveGame)SaveGame.serializer.Deserialize(fs);
            Console.WriteLine($"    - Verified Main Save XML ({new FileInfo(mainFile).Length:N0} bytes): " +
                              $"Farmer='{loadedSave.player.Name}', Farm='{loadedSave.player.farmName.Value}', " +
                              $"Year={loadedSave.year} {loadedSave.currentSeason} Day {loadedSave.dayOfMonth}, " +
                              $"Locations={loadedSave.locations.Count}, FarmPerfect={loadedSave.farmPerfect}");
        }
        using (var fs = File.OpenRead(infoFile))
        {
            var loadedInfo = (Farmer)SaveGame.farmerSerializer.Deserialize(fs);
            Console.WriteLine($"    - Verified SaveGameInfo XML ({new FileInfo(infoFile).Length:N0} bytes): " +
                              $"Farmer='{loadedInfo.Name}', Money={loadedInfo.Money:N0}g, Version={loadedInfo.gameVersion}");
        }

        Console.WriteLine($"SUCCESS! Brand-new 100% Perfection save created at: {saveDir}");
    }

    private static bool TryBuildNear(Farm farm, string buildingId, Vector2 preferred, out Vector2 placedAt, out Building constructed)
    {
        bool FootprintFree(Vector2 origin, int w, int h)
        {
            var rect = new Rectangle((int)origin.X, (int)origin.Y, w, h);
            for (int y = rect.Top; y < rect.Bottom; y++)
            {
                for (int x = rect.Left; x < rect.Right; x++)
                {
                    if (farm.doesTileHaveProperty(x, y, "Buildable", "Back") == null &&
                        farm.doesTileHaveProperty(x, y, "Diggable", "Back") == null)
                        return false;
                    if (farm.isWaterTile(x, y))
                        return false;
                }
            }
            foreach (var b in farm.buildings)
            {
                var bRect = new Rectangle(b.tileX.Value - 1, b.tileY.Value - 1, b.tilesWide.Value + 2, b.tilesHigh.Value + 2);
                if (rect.Intersects(bRect))
                    return false;
            }
            return true;
        }

        int width = buildingId == "Stable" ? 4 : 3;
        int height = 2;

        if (FootprintFree(preferred, width, height) &&
            farm.buildStructure(buildingId, preferred, Game1.player, out constructed, true, true))
        {
            placedAt = preferred;
            return true;
        }
        for (int radius = 1; radius <= 25; radius++)
        {
            for (int dy = -radius; dy <= radius; dy++)
            {
                for (int dx = -radius; dx <= radius; dx++)
                {
                    if (Math.Abs(dx) != radius && Math.Abs(dy) != radius) continue;
                    var tile = new Vector2(preferred.X + dx, preferred.Y + dy);
                    if (tile.X < 6 || tile.Y < 8 || tile.X > 72 || tile.Y > 56) continue;
                    if (FootprintFree(tile, width, height) &&
                        farm.buildStructure(buildingId, tile, Game1.player, out constructed, true, true))
                    {
                        placedAt = tile;
                        return true;
                    }
                }
            }
        }
        placedAt = Vector2.Zero;
        constructed = null;
        return false;
    }
}
