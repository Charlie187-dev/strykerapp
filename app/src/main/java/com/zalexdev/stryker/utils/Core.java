package com.zalexdev.stryker.utils;

import static android.Manifest.permission.WRITE_EXTERNAL_STORAGE;
import static android.content.Context.VIBRATOR_SERVICE;
import static android.content.Context.WIFI_SERVICE;
import static android.os.Build.VERSION.SDK_INT;
import static android.os.Environment.getExternalStorageDirectory;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.Dialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.preference.PreferenceManager;
import android.text.TextUtils;
import android.text.format.Formatter;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.cardview.widget.CardView;
import androidx.core.app.ActivityCompat;
import androidx.core.content.FileProvider;
import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKeys;
import androidx.viewpager.widget.ViewPager;
import androidx.viewpager2.widget.ViewPager2;

import com.google.android.material.switchmaterial.SwitchMaterial;
import com.zalexdev.stryker.BuildConfig;
import com.zalexdev.stryker.R;
import com.zalexdev.stryker.custom.Credentials;
import com.zalexdev.stryker.custom.Device;
import com.zalexdev.stryker.custom.Exploit;
import com.zalexdev.stryker.custom.Module;
import com.zalexdev.stryker.custom.Site;
import com.zalexdev.stryker.engine.Apt;
import com.zalexdev.stryker.engine.EngineType;
import com.zalexdev.stryker.engine.GuestCore;
import com.zalexdev.stryker.engine.RootlessEngine;
import com.zalexdev.stryker.logger.LogTool;
import com.zalexdev.stryker.logger.Logger;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.net.HttpURLConnection;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import com.stryker.terminal.bridge.StrykerLog;


public class Core {

    public final static String EXECUTE = "/data/data/com.zalexdev.stryker/files/chroot_exec ";
    public final static String BUSYBOX = "/data/data/com.zalexdev.stryker/files/busybox ";
    public final static String SHELL = "bash";
    public final static String CHROOT_ROOT = "/data/local/stryker/release";

    public final static String CHROOT_MARKER_VERSION = "6.5";
    public final static String CHROOT_MARKER = CHROOT_ROOT + "/" + CHROOT_MARKER_VERSION;
    private final static String[] LEGACY_CHROOT_MARKERS = {"6.0", "4.0"};
    public final static String HIDDEN_MAC = "XX:XX:XX:XX:XX:XX";
    public final String versionName = BuildConfig.VERSION_NAME;
    public final int versionInt = BuildConfig.VERSION_CODE;
    public HashMap<String, String> vendorDB = new HashMap<String, String>();
    private final SharedPreferences preferences;
    public Context context;
    public Process process;
    public MonitorManager monitorManager;
    public Logger logger;
    public SQLiteDatabase db;
    public SQLiteDatabase dbCodename;
    public SQLiteDatabase dbAdapters;

    // --- perf caches (see PERFORMANCE-10X.md) ---
    // Each `su` spawn and each SQLite LIKE-scan is expensive; these caches
    // collapse repeated checks (tool presence, /proc/mounts, vendor lookups,
    // exploit-list parsing) into one computation with explicit invalidation
    // whenever the underlying fact changes through this class.
    private final TtlCache<String, Boolean> toolInstalledCache = new TtlCache<>(15_000, 32);
    private volatile ArrayList<String> mountSnapshot;
    private volatile long mountSnapshotAtNanos;
    private static final long MOUNT_CACHE_TTL_MS = 1500;
    private final Object dbLock = new Object();
    private final Map<String, String> vendorCache = Collections.synchronizedMap(
            new LinkedHashMap<String, String>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
                    return size() > 512;
                }
            });
    private final Map<String, String> codenameCache = Collections.synchronizedMap(
            new LinkedHashMap<String, String>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
                    return size() > 512;
                }
            });
    private volatile ArrayList<Exploit> exploitsCache;
    private final Object exploitsLock = new Object();
    private volatile ArrayList<String> normalizedRoutersCache;

    private com.zalexdev.stryker.engine.EngineType engineOverride;

    public Core overrideEngine(com.zalexdev.stryker.engine.EngineType type) {
        this.engineOverride = type;
        return this;
    }

    public com.zalexdev.stryker.engine.EngineType engineOverride() {
        return engineOverride;
    }

    public Core(Context context) {

        SharedPreferences preferences1;
        this.context = context;
        try {
            String masterKeyAlias = MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC);
                    preferences1 =  EncryptedSharedPreferences.create(
                    "touchMeAndGetPhoneReset",
                    masterKeyAlias,
                    context,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            );
        } catch (GeneralSecurityException | IOException e) {
            e.printStackTrace();
            try {
                String masterKeyAlias = MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC);
                    preferences1 =  EncryptedSharedPreferences.create(
                    "touchMeAndGetPhoneReset",
                    masterKeyAlias,
                    context,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            ); } catch (GeneralSecurityException | IOException ex) {
            ex.printStackTrace();
            preferences1 = PreferenceManager.getDefaultSharedPreferences(context);
        }}
        preferences = preferences1;
        logger = new Logger();
        monitorManager = new MonitorManager(this);
    }

    public Context getContext() {
        return context;
    }

    public int connectWiFi2(String ssid, String psk){
        WifiConfiguration wifiConfig = new WifiConfiguration();
        wifiConfig.SSID = String.format("\"%s\"", ssid);
        wifiConfig.preSharedKey = String.format("\"%s\"",psk);
        WifiManager wifiManager = (WifiManager) context.getSystemService(WIFI_SERVICE);
        int netId = wifiManager.addNetwork(wifiConfig);
        wifiManager.disconnect();
        wifiManager.enableNetwork(netId, true);
        wifiManager.reconnect();
        return netId;
    }

    public void deleteWifi(int netid){
        WifiManager wifiManager = (WifiManager)context.getSystemService(WIFI_SERVICE);
        wifiManager.removeNetwork(netid);
    }

    public void saveNetwork(String bssid, String psk, String pin, String ssid){
        if (bssid == null || bssid.trim().isEmpty()) return;
        ArrayList<String> nw = new ArrayList<>();
        nw.add(psk == null ? "" : psk);
        nw.add(pin == null ? "" : pin);
        nw.add(ssid == null ? "" : ssid);
        nw.add(bssid);
        putListString(bssid,nw);
        addSavedNetwork(bssid);
    }
    public ArrayList<ArrayList<String>> getSavedNetworks(){
        ArrayList<ArrayList<String>> networks = new ArrayList<>();
        for (String bssid : new LinkedHashSet<>(getListString("bssids"))) {
            if (bssid == null || bssid.isEmpty()) continue;
            ArrayList<String> network = getListString(bssid);
            if (network.size() >= 4) networks.add(network);
        }
        return networks;
    }

    public void addSavedNetwork(String bssid){
        ArrayList<String> bssids = getListString("bssids");
        if (bssids.contains(bssid)) return;
        bssids.add(bssid);
        putListString("bssids",bssids);
    }
    public void removeSavedNetwork(String bssid){
        ArrayList<String> bssids = getListString("bssids");
        bssids.removeAll(Collections.singleton(bssid));
        putListString("bssids",bssids);
        remove(bssid);
    }

    public void copyToClipBoard(String s){
        ClipboardManager clipboard = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData clip = ClipData.newPlainText("Stryker", s);
        clipboard.setPrimaryClip(clip);
    }
    public ArrayList<String> getNetwork(String bssid){
        return getListString(bssid);
    }


    public int getInt(String key) {
        return preferences.getInt(key, 0);
    }

    public int getInt(String key, int defaultValue) {
        return preferences.getInt(key, defaultValue);
    }


    public String getString(String key) {
        return preferences.getString(key, "");
    }
    public ArrayList<String> getListString(String key) {
        try {
            return new ArrayList<>(Arrays.asList(TextUtils.split(preferences.getString(key, ""), "‚‗‚")));
        } catch (RuntimeException e) {
            logger.writeLine("Unreadable stored value '" + key + "': " + e, 3, LogTool.CORE);
            return new ArrayList<>();
        }
    }


    public boolean getBoolean(String key) {
        if (preferences != null){
            return preferences.getBoolean(key, false);}else{
            return false;
        }
    }

    public void putInt(String key, int value) {
        isNull(key);
        preferences.edit().putInt(key, value).apply();
    }


    public void putString(String key, String value) {
        isNull(key);
        preferences.edit().putString(key, value).apply();
    }

    public void putListString(String key, ArrayList<String> stringList) {
        isNull(key);
        String[] myStringList = stringList.toArray(new String[stringList.size()]);
        preferences.edit().putString(key, TextUtils.join("‚‗‚", myStringList)).apply();
    }

    public void putBoolean(String key, boolean value) {
        isNull(key);
        preferences.edit().putBoolean(key, value).apply();
        String tool = prefKeyToTool(key);
        if (tool != null) toolInstalledCache.invalidate(tool);
    }

    private static String prefKeyToTool(String key) {
        if ("msf".equals(key)) return "metasploit";
        if ("nuclei".equals(key)) return "nuclei";
        if ("hydra".equals(key)) return "hydra";
        if ("cameradar".equals(key)) return "cameradar";
        return null;
    }

    public void remove(String key) {
        preferences.edit().remove(key).apply();
    }

    public boolean contains(String key) {
        return preferences != null && preferences.contains(key);
    }

    public void clear() {
        preferences.edit().clear().apply();
    }

    private void isNull(String key) {
        if (key == null) {
            throw new NullPointerException();
        }
    }


    public Logger getLogger() {
        return logger;
    }

    public void toaster(String msg) {
        Toast toast = Toast.makeText(context,
                msg, Toast.LENGTH_SHORT);
        toast.show();
    }
    public void toaster(Activity activity,String msg) {
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                Toast toast = Toast.makeText(activity,
                        msg, Toast.LENGTH_SHORT);
                toast.show();
            }
        });

    }





    public void vibrate(int mil) {
        if (SDK_INT >= 26) {
            ((Vibrator) context.getSystemService(VIBRATOR_SERVICE)).vibrate(VibrationEffect.createOneShot(mil, VibrationEffect.DEFAULT_AMPLITUDE));
        } else {
            ((Vibrator) context.getSystemService(VIBRATOR_SERVICE)).vibrate(mil);
        }
    }

    public String guestShare() {
        if (isRootless()) return guest().guestSharePath();
        return "/sdcard/Stryker";
    }

    public String hostPath(String path) {
        if (path == null || path.isEmpty()) return null;
        String mapped = null;
        String guestRoot = null;
        for (String candidate : new String[]{"/sdcard/Stryker", "/host"}) {
            if (path.equals(candidate) || path.startsWith(candidate + "/")) {
                guestRoot = candidate;
                break;
            }
        }
        if (guestRoot != null) {
            mapped = getShareRoot() + path.substring(guestRoot.length());
        } else {
            String legacyRoot = getStorage() + "Stryker";
            if (path.startsWith(legacyRoot)) {
                mapped = getShareRoot() + path.substring(legacyRoot.length());
            } else if (path.startsWith(getStorage())) {
                mapped = path;
            }
        }
        return reachableByApp(mapped) ? mapped : null;
    }

    public ArrayList<String> getListFiles(String parentDir) {
        String host = hostPath(parentDir);
        if (host != null) {
            ArrayList<String> names = new ArrayList<>();
            File[] fs = new File(host).listFiles();
            if (fs != null) for (File f : fs) names.add(f.getName());
            return names;
        }
        return customCommand("ls "+parentDir);
    }


    public void saveExploit(Exploit exploit){
        ArrayList<String> exploits = getListString("exploits");
        exploits.add(parseExploit(exploit));
        putListString("exploits",exploits);
        synchronized (exploitsLock) { exploitsCache = null; }
    }
    public String parseExploit(Exploit exploit){
        JSONObject exp = new JSONObject();
        try {
            exp.put("title",exploit.getTitle());
            exp.put("path",exploit.getPath());
            exp.put("pattern",exploit.getSuccesspatern());
            exp.put("lang",exploit.getLang());
            exp.put("args",exploit.getArgs());
            exp.put("issys",exploit.getIssystem());
        } catch (JSONException e) {
            e.printStackTrace();
        }
        return exp.toString();
    }

    public Exploit getExploitByTitle(String title){
        Exploit t = new Exploit();
        ArrayList<Exploit> exploits = getExploits();
        for (Exploit e: exploits){
            if (title != null && title.equals(e.getTitle())){
                t = e;
                break;
            }
        }
        return t;
    }
    public void updateExploits(){
        customChrootCommand("rm -rf /exploits; mkdir -p /exploits; "
                + "cp -f " + guestShare() + "/exploits/* /exploits/ 2>/dev/null; "
                + "chmod -R 0755 /exploits", true);
    }

    public void deleteExploit(int id){
        ArrayList<String> exploits = getListString("exploits");
        exploits.remove(id);
        putListString("exploits",exploits);
        synchronized (exploitsLock) { exploitsCache = null; }
    }
    public Exploit unparseExploit(String exploitstring){
        Exploit exploit = new Exploit();
        try {
            JSONObject exp = new JSONObject(exploitstring);
            exploit.setTitle(exp.getString("title"));
            exploit.setPath(exp.getString("path"));
            exploit.setSuccesspatern(exp.getString("pattern"));
            exploit.setLang(exp.getString("lang"));
            exploit.setArgs(exp.getString("args"));
            exploit.setIssystem(exp.getBoolean("issys"));
        } catch (JSONException e) {e.printStackTrace();}
        return exploit;
    }
    private static Exploit defaultExploit(String title, String path, String args, String pattern) {
        Exploit e = new Exploit();
        e.setTitle(title);
        e.setPath(path);
        e.setArgs(args);
        e.setIssystem(true);
        e.setSuccesspatern(pattern);
        e.setLang("Python");
        return e;
    }

    private static Exploit copyExploit(Exploit e) {
        Exploit c = new Exploit();
        c.path = e.path;
        c.lang = e.lang;
        c.title = e.title;
        c.successpatern = e.successpatern;
        c.args = e.args;
        c.ip = e.ip;
        c.port = e.port;
        c.gw = e.gw;
        c.mask = e.mask;
        c.mac = e.mac;
        c.issystem = e.issystem;
        c.command = e.command;
        return c;
    }

    /**
     * Exploit list, parsed once and cached. Callers always receive deep
     * copies: several call sites mutate the returned objects (setIp/setGw/
     * setCommand before launching), and those mutations must never leak
     * into the cached prototypes or the next caller.
     */
    public ArrayList<Exploit> getExploits(){
        synchronized (exploitsLock) {
            if (exploitsCache != null) {
                ArrayList<Exploit> copies = new ArrayList<>(exploitsCache.size());
                for (Exploit e : exploitsCache) copies.add(copyExploit(e));
                return copies;
            }
            ArrayList<Exploit> list = new ArrayList<>();
            HashSet<String> titles = new HashSet<>();
            for (String raw : getListString("exploits")) {
                Exploit parsed = unparseExploit(raw);
                list.add(parsed);
                if (parsed.getTitle() != null) titles.add(parsed.getTitle());
            }
            // Seed bundled defaults. (Previously: 4x list.toString().contains()
            // scans over every stored JSON blob, and seeded items only showed
            // up on the *next* call. Now checked against a title set and
            // included immediately.)
            Exploit[] defaults = {
                    defaultExploit("EternalBlue", "eternalscan.py", " {IP}", "VUNLFOUNDED"),
                    defaultExploit("SMBGhost", "ghostscanner.py", " {IP}", "VUNLFOUNDED"),
                    defaultExploit("Bluekeep", "bluekeepscan.py", " {IP}", "VULNERABLE"),
                    defaultExploit("CVE-2022-27255", "checker.py", " {IP} {PORT}", "Target vulnerable"),
            };
            for (Exploit d : defaults) {
                if (!titles.contains(d.getTitle())) {
                    saveExploit(d);
                    list.add(d);
                }
            }
            exploitsCache = list;
            ArrayList<Exploit> copies = new ArrayList<>(list.size());
            for (Exploit e : list) copies.add(copyExploit(e));
            return copies;
        }
    }

    public static boolean isArm64() {
        if (Build.SUPPORTED_ABIS == null) return false;
        for (String abi : Build.SUPPORTED_ABIS) {
            if ("arm64-v8a".equals(abi)) return true;
        }
        return false;
    }
    public void scale(View v, Float x){
        v.animate().scaleY(x);
        v.animate().scaleX(x);
    }

    @Deprecated
    public String getDeviceNameByPid(String vidPid) {
        if (vidPid == null || !vidPid.contains(":")) return "Unknown";
        String[] parts = vidPid.split(":");
        String raw = com.zalexdev.stryker.netdetect.LegacyDeviceDb.lookupRaw(context, parts[0], parts[1]);
        return raw != null ? raw : "Unknown";
    }

    public String getStorage() {
        return getExternalStorageDirectory().getAbsolutePath() + "/";
    }

    public String getShareRoot() {
        if (isRootless()) {
            File d = guest().shareDir();
            if (d != null) return d.getAbsolutePath();
            File ext = context.getExternalFilesDir(null);
            if (ext != null) return new File(ext, "Stryker").getAbsolutePath();
        }
        return getStorage() + "Stryker";
    }

    public boolean hasAllFilesAccess() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                return android.os.Environment.isExternalStorageManager();
            }
            return context.checkSelfPermission(WRITE_EXTERNAL_STORAGE)
                    == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean reachableByApp(String path) {
        if (path == null) return false;
        if (!path.startsWith(getStorage())) return true;
        if (hasAllFilesAccess()) return true;
        File ext = context.getExternalFilesDir(null);
        return ext != null && path.startsWith(ext.getAbsolutePath());
    }
    public final static String PIXIE_HEURISTIC_ASSET = "routes.txt";
    public final static String PIXIE_VERIFIED_ASSET = "pixie_verified.txt";

    private static volatile ArrayList<String> pixieHeuristic;
    private static volatile HashSet<String> pixieVerified;

    private static String normalizeModel(String model) {
        if (model == null) return "";
        return model.trim().replaceAll("\\s+", " ").toLowerCase(Locale.ROOT);
    }

    private ArrayList<String> readAssetLines(String asset) {
        ArrayList<String> lines = new ArrayList<>();
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new InputStreamReader(context.getAssets().open(asset)));
            String line;
            while ((line = reader.readLine()) != null) {
                String v = normalizeModel(line);
                if (!v.isEmpty()) lines.add(v);
            }
        } catch (IOException e) {
            logger.writeLine("Cannot read " + asset + ": " + e.getMessage(), 3);
        } finally {
            if (reader != null) try { reader.close(); } catch (IOException ignored) {}
        }
        return lines;
    }

    private ArrayList<String> heuristicModels() {
        ArrayList<String> cached = pixieHeuristic;
        if (cached == null) {
            cached = readAssetLines(PIXIE_HEURISTIC_ASSET);
            pixieHeuristic = cached;
        }
        return cached;
    }

    private HashSet<String> verifiedModels() {
        HashSet<String> cached = pixieVerified;
        if (cached == null) {
            cached = new HashSet<>(readAssetLines(PIXIE_VERIFIED_ASSET));
            pixieVerified = cached;
        }
        return cached;
    }

    public boolean isPixieVerified(String model) {
        String needle = normalizeModel(model);
        return !needle.isEmpty() && verifiedModels().contains(needle);
    }

    public boolean checkModel(String model){
        String needle = normalizeModel(model);
        if (needle.isEmpty()) return false;
        if (verifiedModels().contains(needle)) return true;
        for (String m : heuristicModels()) {
            if (needle.contains(m)) return true;
        }
        for (String v : normalizedRouters()) {
            if (needle.contains(v)) return true;
        }
        return false;
    }

    private ArrayList<String> normalizedRouters() {
        ArrayList<String> cached = normalizedRoutersCache;
        if (cached == null) {
            cached = new ArrayList<>();
            for (String m : getRouters()) {
                String v = normalizeModel(m);
                if (!v.isEmpty()) cached.add(v);
            }
            normalizedRoutersCache = cached;
        }
        return cached;
    }

    public void installApplication(Context context, String filePath) {
        logger.writeLine("Installing update",1);
        Intent intent = new Intent(Intent.ACTION_VIEW);
        intent.setDataAndType(uriFromFile(context, new File(filePath)), "application/vnd.android.package-archive");
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            context.startActivity(intent);
        } catch (ActivityNotFoundException e) {
            e.printStackTrace();
        }
    }


    private static Uri uriFromFile(Context context, File file) {
        return FileProvider.getUriForFile(context, BuildConfig.APPLICATION_ID + ".provider", file);
    }

    public ArrayList<Module> getModules(){
        return new ArrayList<>();
    }
    public void installModule(String name){
        logger.writeLine("Installing "+name,1);
        ArrayList<String> mods = getListString("installed_modules");
        mods.add(name);
        putListString("installed_modules",mods);
    }
    public boolean checkModule(String name){
        logger.writeLine("Checking if "+name+" is installed",1);
        ArrayList<String> mods = getListString("installed_modules");
        return mods.contains(name);
    }
    public void deleteModule(String name){
        logger.writeLine("Deleting module: "+name,1);
        ArrayList<String> mods = getListString("installed_modules");
        mods.remove(name);
        putListString("installed_modules",mods);
    }

    public String chrootPath(String guestPath){
        if (guestPath == null || guestPath.isEmpty()) return CHROOT_ROOT;
        return CHROOT_ROOT + (guestPath.startsWith("/") ? guestPath : "/" + guestPath);
    }

    private static final class ToolSpec {
        final String prefKey;      // nullable: "installed" flag set by installers
        final String[] guestPaths; // candidate locations inside the guest
        final String binary;       // resolved via `command -v` inside the guest

        ToolSpec(String prefKey, String binary, String... guestPaths) {
            this.prefKey = prefKey;
            this.binary = binary;
            this.guestPaths = guestPaths;
        }
    }

    private static final Map<String, ToolSpec> TOOL_SPECS = new LinkedHashMap<>();
    static {
        TOOL_SPECS.put("metasploit", new ToolSpec("msf", "msfconsole",
                "/opt/metasploit-framework/msfconsole", "/usr/local/bin/msfconsole"));
        TOOL_SPECS.put("nuclei", new ToolSpec("nuclei", "nuclei",
                "/usr/bin/nuclei", "/usr/local/bin/nuclei"));
        TOOL_SPECS.put("hydra", new ToolSpec("hydra", "hydra",
                "/usr/bin/hydra", "/usr/local/bin/hydra"));
        TOOL_SPECS.put("cameradar", new ToolSpec("cameradar", "cameradar",
                "/usr/bin/cameradar", "/usr/local/bin/cameradar"));
        TOOL_SPECS.put("searchsploit", new ToolSpec(null, "searchsploit",
                "/opt/exploitdb/searchsploit", "/usr/local/bin/searchsploit"));
    }

    private static String toolCondition(ToolSpec spec) {
        StringBuilder sb = new StringBuilder();
        for (String p : spec.guestPaths) {
            if (sb.length() > 0) sb.append(" || ");
            sb.append("[ -e ").append(Apt.shellQuote(p)).append(" ]");
        }
        if (sb.length() > 0) sb.append(" || ");
        sb.append("command -v ").append(Apt.shellQuote(spec.binary)).append(" >/dev/null 2>&1");
        return sb.toString();
    }

    public void invalidateToolCache() {
        toolInstalledCache.invalidateAll();
    }

    /**
     * Batched tool-presence check: every not-yet-known tool is tested by ONE
     * guest shell invocation (previously each tool cost up to two `su`
     * spawns — guestFileExists + hasBinary — and a screen listing 5 tools
     * cost up to 10). Results are cached for 15s and invalidated by
     * {@link #uninstallTool}, by installers setting their pref flag (see
     * {@link #putBoolean}), and by {@link #mountCore()}.
     */
    public LinkedHashMap<String, Boolean> isToolsInstalled(String... tools) {
        LinkedHashMap<String, Boolean> result = new LinkedHashMap<>();
        if (tools == null || tools.length == 0) return result;
        ArrayList<String> toQuery = new ArrayList<>();
        ArrayList<ToolSpec> specs = new ArrayList<>();
        for (String tool : tools) {
            if (tool == null || result.containsKey(tool)) continue;
            ToolSpec spec = TOOL_SPECS.get(tool);
            if (spec == null) {
                result.put(tool, Boolean.FALSE);
                continue;
            }
            if (spec.prefKey != null && getBoolean(spec.prefKey)) {
                result.put(tool, Boolean.TRUE);
                continue;
            }
            Boolean cached = toolInstalledCache.get(tool);
            if (cached != null) {
                result.put(tool, cached);
                continue;
            }
            toQuery.add(tool);
            specs.add(spec);
            result.put(tool, Boolean.FALSE); // default until the batch answers
        }
        if (!toQuery.isEmpty()) {
            ArrayList<String> conditions = new ArrayList<>(specs.size());
            for (ToolSpec spec : specs) conditions.add(toolCondition(spec));
            ArrayList<String> out = customChrootCommand(ProbeScript.buildScript(conditions), true);
            int[] codes = ProbeScript.parseProbeOutput(out, conditions.size());
            for (int i = 0; i < toQuery.size(); i++) {
                boolean installed = codes[i] == ProbeScript.YES;
                result.put(toQuery.get(i), installed);
                toolInstalledCache.put(toQuery.get(i), installed);
            }
        }
        return result;
    }

    public boolean isToolInstalled(String tool){
        if (tool == null) return false;
        return Boolean.TRUE.equals(isToolsInstalled(tool).get(tool));
    }

    public boolean uninstallTool(String tool){
        logger.writeLine("Uninstalling tool: "+tool,1);
        switch (tool) {
            case "metasploit":
                guestRemove("/opt/metasploit-framework /opt/msfpc /usr/local/bin/msfconsole "
                        + "/usr/local/bin/msfvenom /usr/local/bin/msfdb /usr/local/bin/msfd "
                        + "/usr/local/bin/msfrpc /usr/local/bin/msfpc");
                customChrootCommand("snap remove metasploit-framework >/dev/null 2>&1 || true", true);
                putBoolean("msf", false);
                break;
            case "nuclei":
                guestRemove("/usr/bin/nuclei /usr/local/bin/nuclei /root/go/bin/nuclei");
                putBoolean("nuclei", false);
                break;
            case "hydra":
                customChrootCommand(TextUtils.join("; ", Apt.env()) + "; " + Apt.remove("hydra"), true);
                guestRemove("/usr/local/bin/hydra");
                putBoolean("hydra", false);
                break;
            case "cameradar":
                guestRemove("/usr/bin/cameradar /usr/local/bin/cameradar /usr/bin/radar "
                        + "/usr/local/bin/radar");
                putBoolean("cameradar", false);
                break;
            case "searchsploit":
                guestRemove("/opt/exploitdb /usr/local/bin/searchsploit");
                break;
            default:
                return false;
        }
        deleteModule(tool);
        remove("install_status_" + tool);
        toolInstalledCache.invalidate(tool);
        return !isToolInstalled(tool);
    }

    public void guestRemove(String spaceSeparatedPaths){
        if (spaceSeparatedPaths == null || spaceSeparatedPaths.trim().isEmpty()) return;
        if (isRootless()) {
            customChrootCommand("rm -rf " + spaceSeparatedPaths, true);
            return;
        }
        StringBuilder cmd = new StringBuilder("rm -rf");
        for (String p : spaceSeparatedPaths.trim().split("\\s+")) {
            if (!p.isEmpty()) cmd.append(' ').append(Apt.shellQuote(chrootPath(p)));
        }
        customCommand(cmd.toString(), true);
    }

    public boolean guestFileExists(String... guestPaths){
        if (guestPaths == null || guestPaths.length == 0) return false;
        StringBuilder test = new StringBuilder();
        for (String p : guestPaths) {
            if (p == null || p.isEmpty()) continue;
            if (test.length() > 0) test.append(" || ");
            test.append("[ -e ").append(Apt.shellQuote(isRootless() ? p : chrootPath(p))).append(" ]");
        }
        if (test.length() == 0) return false;
        String cmd = "{ " + test + "; } && echo " + Apt.INSTALLED_MARK
                + " || echo " + Apt.MISSING_MARK;
        return marked(isRootless() ? customChrootCommand(cmd, true) : customCommand(cmd, true));
    }

    public boolean hasBinary(String bin){
        return marked(customChrootCommand(Apt.hasBinary(bin), true));
    }

    public boolean hasPackage(String pkg){
        return marked(customChrootCommand(Apt.isInstalled(pkg), true));
    }

    private static boolean marked(ArrayList<String> out){
        if (out == null) return false;
        for (String l : out) {
            if (l != null && l.trim().equals(Apt.INSTALLED_MARK)) return true;
        }
        return false;
    }
    public boolean unzip(String zipFile, String targetDirectory)  {
        customCommand(BUSYBOX+"unzip -o "+zipFile+" -d "+targetDirectory);
        return checkFolder(targetDirectory);

    }
    public Boolean mountCore(){
        customMegaCommand("/data/data/com.zalexdev.stryker/files/bootroot");
        invalidateMountCache();
        boolean mounted = isMounted();
        if (mounted) {
            invalidateToolCache();
            try { GuestCore.ensure(this); } catch (Throwable ignored) {}
        }
        return mounted;
    }
    public boolean hasLegacyChroot(){
        if (isRootless()) return false;
        // One batched probe instead of up to 3 sequential su spawns (each
        // of which used to retry 3x with 1.2s sleeps on failure).
        String[] paths = new String[1 + LEGACY_CHROOT_MARKERS.length];
        paths[0] = CHROOT_MARKER;
        for (int i = 0; i < LEGACY_CHROOT_MARKERS.length; i++) {
            paths[1 + i] = CHROOT_ROOT + "/" + LEGACY_CHROOT_MARKERS[i];
        }
        Presence[] found = probePaths("-f", paths);
        if (found[0] == Presence.YES) return false;
        for (int i = 1; i < found.length; i++) {
            if (found[i] == Presence.YES) return true;
        }
        return false;
    }

    /**
     * Cached {@code /proc/mounts} snapshot. Previously every mountsUnder /
     * isMounted / mountTableReadable call spawned its own `su` to cat the
     * file — a single safeDeleteTree cost 2 spawns, unmountCore 2, and the
     * purge loop up to 10 more. Now a burst of checks within
     * {@link #MOUNT_CACHE_TTL_MS} shares one read. Mount/unmount through
     * this class invalidates explicitly; {@link #safeDeleteTree} forces a
     * fresh read before deciding a tree is safe to delete.
     */
    private ArrayList<String> mountSnapshot() {
        ArrayList<String> snap = mountSnapshot;
        if (snap != null
                && System.nanoTime() - mountSnapshotAtNanos
                        < MOUNT_CACHE_TTL_MS * 1_000_000L) {
            return snap;
        }
        return refreshMountSnapshot();
    }

    private ArrayList<String> refreshMountSnapshot() {
        ArrayList<String> lines = customCommand("cat /proc/mounts", true);
        ArrayList<String> snap = lines == null ? new ArrayList<>() : new ArrayList<>(lines);
        mountSnapshot = snap;
        mountSnapshotAtNanos = System.nanoTime();
        return snap;
    }

    public void invalidateMountCache() {
        mountSnapshot = null;
    }

    public ArrayList<String> mountsUnder(String path) {
        ArrayList<String> mounts = new ArrayList<>();
        if (path == null || path.isEmpty()) return mounts;
        String root = path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
        for (String s : mountSnapshot()) {
            if (s == null) continue;
            String[] parts = s.trim().split("\\s+");
            if (parts.length < 2) continue;
            String target = parts[1].replace("\\040", " ");
            if (target.equals(root) || target.startsWith(root + "/")) mounts.add(target);
        }
        return mounts;
    }

    private boolean mountTableReadable() {
        for (String s : mountSnapshot()) {
            if (s != null && s.contains(" / ")) return true;
        }
        return false;
    }

    public boolean safeDeleteTree(String path) {
        if (path == null || path.trim().isEmpty() || path.trim().equals("/")) {
            logger.writeLine("Refusing to delete an empty or root path", 3);
            return false;
        }
        // Destructive path: always decide on a fresh mount table, never a
        // within-TTL snapshot.
        refreshMountSnapshot();
        if (!mountTableReadable()) {
            logger.writeLine("Could not read /proc/mounts — refusing to delete " + path, 3);
            return false;
        }
        ArrayList<String> live = mountsUnder(path);
        if (!live.isEmpty()) {
            StringBuilder sb = new StringBuilder();
            for (String m : live) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(m);
            }
            logger.writeLine("Refusing to delete " + path + " — still mounted: " + sb, 3);
            return false;
        }
        customCommand("rm -rf " + path);
        return true;
    }

    public boolean purgeChroot(){
        logger.writeLine("Removing the previous chroot", 1);
        unmountCore();
        for (int i = 0; i < 10 && !mountsUnder(CHROOT_ROOT).isEmpty(); i++) {
            try { Thread.sleep(500); } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            invalidateMountCache(); // poll fresh each round, not the TTL snapshot
        }
        if (!safeDeleteTree(CHROOT_ROOT)) {
            logger.writeLine("Could not unmount the old chroot — refusing to delete it", 3);
            return false;
        }
        boolean[] dirsLeft = checkFolders(CHROOT_ROOT + "/bin", CHROOT_ROOT + "/usr");
        boolean gone = dirsLeft.length == 2 && !dirsLeft[0] && !dirsLeft[1];
        logger.writeLine(gone ? "Previous chroot removed" : "Previous chroot could not be removed",
                gone ? 2 : 3);
        return gone;
    }

    public Boolean unmountCore(){
        customMegaCommand("/data/data/com.zalexdev.stryker/files/killroot");
        invalidateMountCache();
        return mountTableReadable() && mountsUnder(CHROOT_ROOT).isEmpty();
    }
    public Boolean isMounted(){
        return isChrootMounted(CHROOT_ROOT);
    }
    private boolean isChrootMounted(String root){
        boolean proc = false, sys = false, dev = false, sdcard = false;
        for (String s : mountSnapshot()) {
            if (s == null) continue;
            if (s.contains(" " + root + "/proc ")) proc = true;
            if (s.contains(" " + root + "/sys ")) sys = true;
            if (s.contains(" " + root + "/dev ")) dev = true;
            if (s.contains(" " + root + "/sdcard/Stryker ")) sdcard = true;
        }
        return proc && sys && dev && sdcard;
    }
    public boolean isOldMounted(){
        return checkFolder("/data/local/stryker/beta/sdcard/Stryker");
    }
    private static boolean pingHttp(String url, int timeout) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) URI.create(url).toURL().openConnection();
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(timeout);
            connection.setReadTimeout(timeout);
            int code = connection.getResponseCode();
            return code >= 200 && code != 404 && code != 403;
        } catch (Exception e) {
            return false;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    public boolean ping(String ip, int port,int timeout) {
        return pingHttp(port != 443 ? "http://" + ip + ":" + port + "/" : "https://" + ip + "/", timeout);
    }

    public boolean ping(String ip, int timeout) {
        return pingHttp("https://" + ip + "/", timeout);
    }

    public void moveNext(ViewPager2 mPager) {
        mPager.setCurrentItem(mPager.getCurrentItem() + 1);
    }


    public void movePrevious(ViewPager mPager) {
        mPager.setCurrentItem(mPager.getCurrentItem() - 1);
    }
    public boolean isInstalledOnSdCard() {
        PackageManager pm = context.getPackageManager();
        try {
            PackageInfo pi = pm.getPackageInfo(context.getPackageName(), 0);
            ApplicationInfo ai = pi.applicationInfo;
            return (ai.flags & ApplicationInfo.FLAG_EXTERNAL_STORAGE) == ApplicationInfo.FLAG_EXTERNAL_STORAGE;
        } catch (PackageManager.NameNotFoundException ignored) {
        }

        return false;
    }


    public void reCreateProcess(){
        try {
            if (process != null) {
                process.getOutputStream().write("exit\nexit\n".getBytes());
                process.getOutputStream().flush();
                process.destroy();}
            process = Runtime.getRuntime().exec("su");
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    private volatile boolean suSpawnFailed = false;

    public boolean suSpawnFailed() { return suSpawnFailed; }

    public Process generateSuProcess(){
        try {
            Process process = Runtime.getRuntime().exec("su");
            suSpawnFailed = false;
            return process;
        } catch (IOException e) {
            suSpawnFailed = true;
            logger.writeLine("su is not available on this device", 3);
            try {
                return Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", "exit 1"});
            } catch (IOException ex) {
                return null;
            }
        }
    }


    public enum Presence { YES, NO, UNKNOWN }

    private static final int PROBE_ATTEMPTS = 3;
    private static final long PROBE_RETRY_MS = 1200;

    /**
     * Batched presence probe: N paths answered by ONE `su` invocation
     * (previously one spawn — plus up to 2 retries with 1.2s sleeps — per
     * path). Paths are also shell-quoted now; the old code interpolated
     * them raw, so a path containing spaces broke the test.
     */
    public Presence[] probePaths(String test, String... paths) {
        if (paths == null || paths.length == 0) return new Presence[0];
        Presence[] out = new Presence[paths.length];
        if (isRootless()) {
            for (int i = 0; i < paths.length; i++) {
                if (paths[i] == null) { out[i] = Presence.NO; continue; }
                File f = new File(paths[i]);
                boolean there = "-d".equals(test) ? f.isDirectory() : f.isFile();
                out[i] = there ? Presence.YES : Presence.NO;
            }
            return out;
        }
        ArrayList<String> conditions = new ArrayList<>(paths.length);
        for (String p : paths) conditions.add(ProbeScript.fileTest(test, Apt.shellQuote(p)));
        String cmd = ProbeScript.buildScript(conditions);
        int[] codes = new int[paths.length];
        Arrays.fill(codes, ProbeScript.UNKNOWN);
        for (int attempt = 0; attempt < PROBE_ATTEMPTS; attempt++) {
            codes = ProbeScript.parseProbeOutput(customCommand(cmd, true), paths.length);
            if (ProbeScript.allResolved(codes)) break;
            if (attempt + 1 < PROBE_ATTEMPTS) {
                try {
                    Thread.sleep(PROBE_RETRY_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        int unknown = 0;
        for (int i = 0; i < paths.length; i++) {
            if (codes[i] == ProbeScript.YES) out[i] = Presence.YES;
            else if (codes[i] == ProbeScript.NO) out[i] = Presence.NO;
            else { out[i] = Presence.UNKNOWN; unknown++; }
        }
        if (unknown > 0) {
            logger.writeLine("No answer from su about " + unknown + " of "
                    + paths.length + " probed paths — treating them as unknown", 3);
        }
        return out;
    }

    private Presence probe(String test, String path) {
        logger.writeLine("Checking " + ("-d".equals(test) ? "folder " : "file ") + path, 1);
        Presence[] r = probePaths(test, path);
        return r.length > 0 ? r[0] : Presence.UNKNOWN;
    }

    public Presence probeFile(String path)   { return probe("-f", path); }

    public Presence probeFolder(String path) { return probe("-d", path); }

    public boolean checkFile(String path){
        return probeFile(path) == Presence.YES;
    }

    public boolean checkFolder(String path){
        return probeFolder(path) == Presence.YES;
    }

    /** Batched {@link #checkFile(String)}: one `su` spawn for all paths. */
    public boolean[] checkFiles(String... paths) {
        Presence[] r = probePaths("-f", paths);
        boolean[] out = new boolean[r.length];
        for (int i = 0; i < r.length; i++) out[i] = r[i] == Presence.YES;
        return out;
    }

    /** Batched {@link #checkFolder(String)}: one `su` spawn for all paths. */
    public boolean[] checkFolders(String... paths) {
        Presence[] r = probePaths("-d", paths);
        boolean[] out = new boolean[r.length];
        for (int i = 0; i < r.length; i++) out[i] = r[i] == Presence.YES;
        return out;
    }
    public boolean checkMagiskNotification(){
        reCreateProcess();
        if (!getBoolean("offed")){
        String cmd = "/data/data/com.zalexdev.stryker/files/sqlite3 /data/adb/magisk.db \"SELECT notification FROM policies WHERE package_name='com.zalexdev.stryker';\"";
        boolean b = Core.contains(customCommand(cmd),"1");
        if (!b) {
            cmd = "/data/data/com.zalexdev.stryker/files/sqlite3 /data/adb/magisk.db \"SELECT notification FROM policies WHERE uid='"+android.os.Process.myUid()+"';\"";
            b = Core.contains(customCommand(cmd),"1");
        }
        return b;}else{
            return false;
        }
    }

    public boolean checkRoot(){
        return contains(customCommand("id"),"uid=0");
    }


    private static final String RC_MARK = "__STRYKER_RC__";
    private static final long IDLE_LIMIT_MS = 10 * 60 * 1000L;

    private ArrayList<String> pumpProcess(Process process, String script, boolean log, String tool,
                                          boolean answerNoOnPrompt) {
        return pumpProcess(process, script, log, tool, answerNoOnPrompt, IDLE_LIMIT_MS);
    }

    private ArrayList<String> pumpProcess(Process process, String script, boolean log, String tool,
                                          boolean answerNoOnPrompt, long idleLimitMs) {
        ArrayList<String> result = new ArrayList<>();
        if (process == null) return result;
        final ArrayList<String> errors = new ArrayList<>();
        Thread errReader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(process.getErrorStream()))) {
                String l;
                while ((l = br.readLine()) != null) {
                    synchronized (errors) { errors.add(l); }
                    if (log) logger.writeLine(l, 3, tool);
                }
            } catch (IOException ignored) {
            }
        }, "stryker-su-stderr");
        errReader.setDaemon(true);
        errReader.start();
        final long[] lastActivity = {android.os.SystemClock.elapsedRealtime()};
        final boolean[] finished = {false};
        final boolean[] timedOut = {false};
        Thread watchdog = new Thread(() -> {
            while (!finished[0]) {
                try { Thread.sleep(5000); } catch (InterruptedException e) { return; }
                if (finished[0]) return;
                if (android.os.SystemClock.elapsedRealtime() - lastActivity[0] > idleLimitMs) {
                    timedOut[0] = true;
                    process.destroy();
                    return;
                }
            }
        }, "stryker-su-watchdog");
        watchdog.setDaemon(true);
        if (idleLimitMs > 0) watchdog.start();
        boolean sawMark = false;
        try {
            OutputStream stdin = process.getOutputStream();
            stdin.write(script.getBytes());
            stdin.flush();
            if (!answerNoOnPrompt) stdin.close();
            BufferedReader br = new BufferedReader(new InputStreamReader(process.getInputStream()));
            String line;
            boolean pendingBlank = false;
            while ((line = br.readLine()) != null) {
                if (line.startsWith(RC_MARK)) {
                    sawMark = true;
                    break;
                }
                lastActivity[0] = android.os.SystemClock.elapsedRealtime();
                if (line.isEmpty()) {
                    pendingBlank = true;
                    continue;
                }
                if (pendingBlank) {
                    pendingBlank = false;
                    result.add("");
                    if (log) logger.writeLine("", 2, tool);
                }
                result.add(line);
                if (log) logger.writeLine(line, 2, tool);
                if (answerNoOnPrompt && line.contains("no interfaces assigned")) {
                    if (log) logger.writeLine("No interfaces assigned. Answering no", 3, tool);
                    stdin.write("n\n".getBytes());
                    stdin.flush();
                }
            }
            if (answerNoOnPrompt) {
                try { stdin.close(); } catch (IOException ignored) {}
            }
            if (!sawMark) process.waitFor();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException ignored) {
        } finally {
            finished[0] = true;
            watchdog.interrupt();
            try { errReader.join(sawMark ? 300 : 2000); } catch (InterruptedException ignored) {}
            process.destroy();
        }
        if (timedOut[0]) {
            String msg = "command produced no output for " + (IDLE_LIMIT_MS / 60000)
                    + " min and was killed";
            result.add("[E] " + msg);
            logger.writeLine(msg, 3, tool);
        }
        synchronized (errors) { result.addAll(errors); }
        return result;
    }

    private static String terminated(String command) {
        return command + "\nprintf '\\n" + RC_MARK + "%s\\n' \"$?\"\n";
    }

    public String executeCommand(String command){
        String tool = LogTool.classify(command);
        logger.writeLine("Executing command: " + command,1, tool);
        ArrayList<String> lines = pumpProcess(generateSuProcess(),
                terminated(command) + "exit\nexit\n", true, tool, false);
        StringBuilder result = new StringBuilder();
        for (String l : lines) result.append(l).append('\n');
        if (result.length() > 0) result.setLength(result.length() - 1);
        return result.toString();
    }
    public ArrayList<String> customCommand(String command){
        String tool = LogTool.classify(command);
        logger.writeLine("Executing command: " + command,1, tool);
        return pumpProcess(generateSuProcess(), terminated(command) + "exit\nexit\n", true, tool, false);
    }
    public ArrayList<String> customCommand(String command,boolean nolog){
        return pumpProcess(generateSuProcess(), terminated(command) + "exit\n", false, null, false);
    }

    public ArrayList<String> customCommand(String command, long idleLimitMs){
        String tool = LogTool.classify(command);
        logger.writeLine("Executing command: " + command, 1, tool);
        return pumpProcess(generateSuProcess(), terminated(command) + "exit\nexit\n",
                true, tool, false, idleLimitMs);
    }
    public void threadCommand(String cmd){StrykerThreads.io().execute(() -> customCommand(cmd));}

    public void threadChrootCommand(String cmd){StrykerThreads.io().execute(() -> customChrootCommand(cmd));}


    public ArrayList<String> customMegaCommand(String command){
        Process process;
        try {
            process = Runtime.getRuntime().exec("su -mm");
        } catch (IOException e) {
            e.printStackTrace();
            return new ArrayList<>();
        }
        String tool = LogTool.classify(command);
        logger.writeLine("Executing command: " + command,1, tool);
        return pumpProcess(process, terminated(command), true, tool, false);
    }
    public boolean isRootless() {
        return EngineType.isRootless(this);
    }

    public RootlessEngine rootless() {
        return RootlessEngine.get(context);
    }

    public com.zalexdev.stryker.engine.GuestEngine guest() {
        return com.zalexdev.stryker.engine.Engines.active(this);
    }

    public ArrayList<String> customChrootCommand(String command)  {
        if (isRootless()) {
            String tool = LogTool.classify(command);
            logger.writeLine("Executing rootless command: " + command, 1, tool);
            ArrayList<String> out = guest().exec(command);
            for (String l : out) logger.writeLine(l, 2, tool);
            return out;
        }
        String tool = LogTool.classify(command);
        logger.writeLine("Executing chroot command: " + command,1, tool);
        return pumpProcess(generateSuProcess(),
                EXECUTE + "'" + SHELL + "'\n" + terminated(command) + "exit\n", true, tool, true);
    }

    public ArrayList<String> customChrootCommand(String command, boolean nolog)  {
        if (isRootless()) {
            return guest().exec(command);
        }
        return pumpProcess(generateSuProcess(),
                EXECUTE + "'" + SHELL + "'\n" + terminated(command) + "exit\n", false, null, false);
    }

    public void stopAirodump(String outputPrefix) {
        String match = GuestFiles.shellQuote("^airodump-ng .* -w " + outputPrefix + " ");
        customChrootCommand("pkill -INT -f " + match + " >/dev/null 2>&1; "
                + "for i in 1 2 3 4 5; do pgrep -f " + match + " >/dev/null 2>&1 || break; sleep 1; done; true", true);
    }

    @Deprecated
    public boolean guestHasBinary(String bin) {
        return hasBinary(bin);
    }

    public static final String BUSYBOX_ASSET = "busybox64";

    public static File busyboxFile(Context ctx) {
        return new File(ctx.getFilesDir(), "busybox");
    }

    public static boolean extractBusybox(Context ctx) {
        return extractBusybox(ctx, false);
    }

    public static boolean extractBusybox(Context ctx, boolean force) {
        File out = busyboxFile(ctx);
        if (!force && out.length() > 0 && out.canExecute()) return true;
        File tmp = new File(out.getParentFile(), "busybox.part");
        try (InputStream in = ctx.getAssets().open(BUSYBOX_ASSET);
             OutputStream os = new FileOutputStream(tmp)) {
            byte[] buf = new byte[8192];
            int r;
            while ((r = in.read(buf)) != -1) os.write(buf, 0, r);
            os.flush();
        } catch (IOException e) {
            StrykerLog.e("Core", "Failed to extract " + BUSYBOX_ASSET, e);
            tmp.delete();
            return out.length() > 0 && out.canExecute();
        }
        if (tmp.length() <= 0) {
            tmp.delete();
            return false;
        }
        try { tmp.setExecutable(true, false); } catch (Exception ignored) {}
        out.delete();
        if (!tmp.renameTo(out)) {
            tmp.delete();
            return false;
        }
        try { out.setExecutable(true, false); } catch (Exception ignored) {}
        return true;
    }

    public boolean busyboxUsable() {
        for (String l : customCommand(BUSYBOX + "true >/dev/null 2>&1; echo BBEXIT=$?", true)) {
            if (l != null && l.contains("BBEXIT=0")) return true;
        }
        return false;
    }

    public String tarCommand() {
        if (busyboxUsable()) return BUSYBOX + "tar";
        extractBusybox(context, true);
        if (busyboxUsable()) return BUSYBOX + "tar";
        for (String l : customCommand("command -v tar 2>/dev/null", true)) {
            if (l != null && l.trim().startsWith("/")) return l.trim();
        }
        return null;
    }

    public String tarFailureReason() {
        if (suSpawnFailed() || !checkRoot()) {
            return "no root access — su did not return a root shell";
        }
        return "no usable tar — busybox could not run and the system provides none";
    }

    public void moveFile(@NonNull String source, @NonNull String destination){
        if (isRootless()) {
            try {
                File src = new File(source);
                File dst = new File(destination);
                if (dst.getParentFile() != null) dst.getParentFile().mkdirs();
                if (!src.renameTo(dst)) {
                    try (InputStream in = new java.io.FileInputStream(src);
                         OutputStream out = new FileOutputStream(dst)) {
                        byte[] buf = new byte[8192]; int r;
                        while ((r = in.read(buf)) != -1) out.write(buf, 0, r);
                    }
                    src.delete();
                }
            } catch (Exception e) {
                logger.writeLine("Rootless move failed: " + e.getMessage(), 3);
            }
            return;
        }
        customCommand("mv " + source + " " + destination);
    }
    public void copyFile(@NonNull String source, @NonNull String destination){
        customCommand("cp -R " + source + " " + destination);

    }
    public void deleteFile(@NonNull String file){
        if (isRootless()) {
            deleteRecursively(new File(file));
            return;
        }
        customCommand("rm -rf " + file);
    }

    private static void deleteRecursively(File target) {
        if (target == null || !target.exists()) return;
        File[] children = target.listFiles();
        if (children != null) {
            for (File c : children) deleteRecursively(c);
        }
        target.delete();
    }

    public void createFolder(@NonNull String folder){
        if (isRootless()) {
            new File(folder).mkdirs();
            return;
        }
        customCommand("mkdir " + folder);

    }
    public void chmodFolder(@NonNull String folder){
        if (isRootless()) return;
        customCommand("chmod 777 -R " + folder);

    }
    public boolean checkInet(){
        logger.writeLine("Checking internet connection...",1);
        return customCommand("ping -c 1 8.8.8.8 ; echo $?").contains("0");
    }





    public String getVendorByMacFromDB(String mac){
        if (mac == null || mac.length() < 8) return "";
        // Keyed by OUI prefix: adapters call this on every bind/scan row,
        // and the old code ran a full-table LIKE '%...%' scan per call.
        // Misses are cached too — unknown OUIs are the common case.
        String prefix = mac.substring(0,8).toUpperCase(Locale.ROOT);
        synchronized (vendorCache) {
            String hit = vendorCache.get(prefix);
            if (hit != null) return hit;
        }
        String vendor = "";
        synchronized (dbLock) {
            Cursor cursor = null;
            try {
                if (db == null || !db.isOpen()){
                    db = SQLiteDatabase.openDatabase("/data/data/com.zalexdev.stryker/files/vendors.db", null, SQLiteDatabase.OPEN_READONLY);
                }
                cursor = db.rawQuery("select MacPrefix,VendorName from macvendor where MacPrefix LIKE '%"+prefix+"%' COLLATE NOCASE", null);
                if (cursor.moveToFirst()) {
                    String name = cursor.getString(1);
                    if (name != null) vendor = name;
                }
            } catch (Exception e) {
                e.printStackTrace();
            } finally {
                if (cursor != null) cursor.close();
            }
        }
        String titled = toTitleCase(vendor);
        synchronized (vendorCache) { vendorCache.put(prefix, titled); }
        return titled;
    }
    public String getDeviceByCodeNameFromDB(String codename){
        if (codename == null || codename.isEmpty()) return "";
        synchronized (codenameCache) {
            String hit = codenameCache.get(codename);
            if (hit != null) return hit;
        }
        String model = "";
        synchronized (dbLock) {
            Cursor cursor = null;
            try {
                if (dbCodename == null || !dbCodename.isOpen()){
                    dbCodename = SQLiteDatabase.openDatabase("/data/data/com.zalexdev.stryker/files/codenames.db", null, SQLiteDatabase.OPEN_READONLY);
                }
                cursor = dbCodename.rawQuery("SELECT manufacture,model FROM codename WHERE codename = '"+codename+"';", null);
                if (cursor.moveToFirst()) {
                    String make = cursor.getString(0);
                    String name = cursor.getString(1);
                    if (make == null) make = "";
                    if (name == null) name = "";
                    model = (make + " " + (make.isEmpty() ? name : name.replace(make, ""))).trim();
                }
            } catch (Exception e) {
                e.printStackTrace();
            } finally {
                if (cursor != null) cursor.close();
            }
        }
        String titled = toTitleCase(model);
        synchronized (codenameCache) { codenameCache.put(codename, titled); }
        return titled;
    }
    public static String toTitleCase(String givenString) {
        if (givenString == null) return "";
        StringBuilder sb = new StringBuilder();
        for (String word : givenString.toLowerCase(Locale.ROOT).split(" ")) {
            if (word.isEmpty()) continue;
            if (sb.length() > 0) sb.append(' ');
            sb.append(Character.toUpperCase(word.charAt(0))).append(word.substring(1));
        }
        return sb.toString();
    }
    public static boolean isNumeric(String string) {


        if(string == null || string.equals("")) {
            return false;
        }else{
            try {
                Integer.parseInt(string);
                return true;
            } catch (NumberFormatException e) {
                return false;

            }}
    }
    public void saveLastNetworkScan(ArrayList<Device> devices){
        ArrayList<String> devs = new ArrayList<>();
        for (Device d : devices){
            devs.add(d.toJSON());
        }
        putListString("last_network_scan",devs);
    }
    public ArrayList<Device> getLastNetworkScan(){
        ArrayList<Device> devices = new ArrayList<>();
        ArrayList<String> devs = getListString("last_network_scan");
        for (String d : devs){
            Device device = new Device();
            device.restoreFromJSON(d);
            devices.add(device);
        }
        return devices;
    }
    public ArrayList<String> getLatestIps(){
        ArrayList<Device> devices = getLastNetworkScan();
        ArrayList<String> ips = new ArrayList<>();
        for (Device d : devices){
            ips.add(d.getIp());}
        return ips;
    }

    public String getLocalIpaddress(){
        WifiManager wm = (WifiManager) context.getSystemService(Context.WIFI_SERVICE);
        return Formatter.formatIpAddress(wm.getConnectionInfo().getIpAddress());
    }
    public boolean isHideEnabled(){
        return getBoolean("hide");
    }
    public boolean isStoreEnabled(){
        return preferences.getBoolean("save_aps", true);
    }
    public boolean isBannerScanEnabled(){
        return preferences.getBoolean("autoBanner", true);
    }

    public boolean isPixieIfaceDown(){
        return preferences.getBoolean("pixie_iface_down", true);
    }

    public boolean isInternalDeauthEnabled(){
        return preferences.getBoolean("internal_deauth", false);
    }

    public String wpsIfaceDownFlag(){
        return isPixieIfaceDown() ? " --iface-down" : "";
    }

    public void wpsDisableWifiIfEnabled(){
        if (isRootless()) return;
        if (isPixieIfaceDown()) customCommand("svc wifi disable");
    }

    public static boolean contains(ArrayList<String> list, String item){
        for (String s : list){if (s.contains(item)){return true;}}
        return false;
    }

    public static String generateString() {return UUID.randomUUID().toString().replace("-", "");}
    public void checkPermission(Activity activity) {
        if (Build.VERSION.SDK_INT > Build.VERSION_CODES.Q) return;
        if (context.checkSelfPermission(WRITE_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
            ActivityCompat.requestPermissions(
                    activity,
                    new String[]{WRITE_EXTERNAL_STORAGE},
                    123
            );
        }
    }

    public boolean hasLocationPermission() {
        try {
            return context.checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION)
                    == PackageManager.PERMISSION_GRANTED;
        } catch (Exception e) {
            return false;
        }
    }

    public void requestLocationPermission(Activity activity) {
        if (activity == null) return;
        try {
            ArrayList<String> wanted = new ArrayList<>();
            if (!hasLocationPermission()) {
                wanted.add(android.Manifest.permission.ACCESS_FINE_LOCATION);
                wanted.add(android.Manifest.permission.ACCESS_COARSE_LOCATION);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                    && context.checkSelfPermission(android.Manifest.permission.NEARBY_WIFI_DEVICES)
                    != PackageManager.PERMISSION_GRANTED) {
                wanted.add(android.Manifest.permission.NEARBY_WIFI_DEVICES);
            }
            if (wanted.isEmpty()) return;
            ActivityCompat.requestPermissions(activity, wanted.toArray(new String[0]), 124);
        } catch (Exception ignored) {
        }
    }

    public void requestAllFilesAccess(Activity activity) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                if (!hasAllFilesAccess()) {
                    Intent i = new Intent(
                            android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                            Uri.parse("package:" + context.getPackageName()));
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    activity.startActivity(i);
                }
            } else {
                checkPermission(activity);
            }
        } catch (Exception e) {
            try { checkPermission(activity); } catch (Exception ignored) {}
        }
    }
    public void openlink(String url) {
        Intent browserIntent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        context.startActivity(browserIntent);
    }
    public ArrayList<Site> getSites(){
        ArrayList<Site> sites = new ArrayList<>();
        ArrayList<String> ss = getListString("sites");
        for (String s : ss){
            sites.add(Site.parseItem(s));
        }
        return sites;
    }
    public void changeSiteByPosition(Site site,int pos){
        ArrayList<String> ss = getListString("sites");
        if (ss.size()>pos ){
        ss.remove(pos);
        ss.add(pos,site.getJSON());
        putListString("sites",ss);}
    }
    public void deleteSiteByPosition(int pos){
        ArrayList<String> ss = getListString("sites");
        ss.remove(pos);

        putListString("sites",ss);
    }
    public int getRandomNumber(int min, int max) {
        return (int) ((Math.random() * (max - min)) + min);
    }
    public int addSite(Site site){
        ArrayList<String> ss = getListString("sites");
        ss.add(site.getJSON());
        putListString("sites",ss);
        return ss.indexOf(site.getJSON());
    }
    public String getDeviceId(){
        if (getString("device_id").length() >1){
            return getString("device_id");
        }else{
            String id = Build.HARDWARE+Build.MODEL+getRandomNumber(100,9999);
            id = id.replace(" ","");
            putString("device_id",id);
            return id;
        }
    }

    public void putRouters(ArrayList<String> routers){if (routers.size() > 0){ putListString("routers",routers); normalizedRoutersCache = null; }}

    public ArrayList<String> getRouters(){
        return getListString("routers");
    }

    public void disableMagiskNotification() {

                if (contains(customCommand("/data/data/com.zalexdev.stryker/files/sqlite3 "
                        + "/data/adb/magisk.db"
                        + " \"UPDATE policies SET logging='0',notification='0' WHERE package_name='"
                        + "com.zalexdev.stryker"
                        + "';\""), "no such"))
                {customCommand("/data/data/com.zalexdev.stryker/files/sqlite3 "
                                        + "/data/adb/magisk.db"
                                        + " \"UPDATE policies SET logging='0',notification='0' WHERE uid='"
                                        + android.os.Process.myUid()
                                        + "';\"");}
    }


    public ArrayList<String> getInterfacesList(){
        ArrayList<String> result = new ArrayList<>();
        for (String[] p : monitorManager.listInterfaces()){
            result.add(p[0]);
        }

        ArrayList<String> latest = new ArrayList<>();
        for (String s : result){
            if (s.contains("wlan")){
                latest.add(s);
            }
        }
        putListString("interfaces",latest);
        return result;
    }

    public ArrayList<String> rootlessPrepWifi(String iface) {
        String cmd =
            "rfkill unblock all 2>/dev/null || for f in /sys/class/rfkill/*/state; do echo 1 > \"$f\" 2>/dev/null; done; "
          + "pkill wpa_supplicant 2>/dev/null; "
          + "for i in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do case \"$i\" in *mon) [ \"$i\" = \"" + iface + "\" ] || iw dev \"$i\" del 2>/dev/null;; esac; done; "
          + "ip link set " + iface + " down 2>/dev/null; "
          + "iw dev " + iface + " set type managed 2>/dev/null; "
          + "ip link set " + iface + " up 2>&1";
        return customChrootCommand(cmd);
    }

    public String getHSInterface(){
        return monitorManager.getHSInterface();
    }
    public String getWPSInterface(){
        return getString("wlan_wps");
    }

    public void setWifiInterface(String iface){
        if (iface == null || iface.isEmpty()) return;
        String previous = getString("wlan_wifi");
        putString("wlan_wifi", iface);
        for (String key : new String[]{"wlan_scan", "wlan_deauth", "wlan_wps"}){
            String current = getString(key);
            if (current == null || current.isEmpty() || current.equals(previous)){
                putString(key, iface);
            }
        }
    }
    public boolean isMonitorModeEnabled(String wlan){
        return monitorManager.isMonitorModeEnabled(wlan);
    }
    public String getDeauthInterface(){
        return monitorManager.getDeauthInterface();
    }

    public Boolean disableMonitorMode(String wlan){
        return monitorManager.disableMonitorMode(wlan);
    }
    public Boolean enableMonitorMode(String wlan){
        return monitorManager.enableMonitorMode(wlan);
    }
    public Boolean enableMonitorMode(String wlan, String channel){
        return monitorManager.enableMonitorMode(wlan,channel);
    }

    public ArrayList<Credentials> getCredentials(){
        ArrayList<String> creds = getListString("creds");
        ArrayList<Credentials> credentialsList = new ArrayList<>();
        for (String cred : creds){
            credentialsList.add(Credentials.fromJson(cred));
        }
        return credentialsList;
    }

    public void addCredentials(Credentials credentials){
        ArrayList<String> credsList = getListString("creds");
        credsList.add(credentials.toJson());
        putListString("creds",credsList);
    }

    public void clearCredentials(){
        putListString("creds",new ArrayList<>());
    }

    public void removeCredentials(int position){
        ArrayList<String> credsList = getListString("creds");
        credsList.remove(position);
        putListString("creds",credsList);
    }

}
