package ru.evgenij.warproot;

import android.app.Activity;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

// WARP root installer: one tap, root granted once in Magisk.
// Sets up kernel WireGuard + per-app routing, no Termux needed.
public class MainActivity extends Activity {
    static final String[] APPS = {
        "com.denz", "com.zello", "com.whatsapp", "org.telegram.messenger",
        "com.facebook.katana", "com.google.android.youtube", "com.instagram.android", "com.radolyn.ayugram"
    };
    static final String[] ENDPOINTS = {
        "188.114.98.1:2408", "188.114.96.1:2408", "188.114.97.1:2408",
        "188.114.99.1:2408", "162.159.192.1:2408", "162.159.193.1:2408",
        "162.159.195.1:2408", "188.114.98.1:500", "162.159.192.1:500"
    };
    TextView status;
    int endpointIdx = 0;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        Updater.check(this);
        getWindow().setStatusBarColor(android.graphics.Color.BLACK);
        getWindow().getDecorView().setSystemUiVisibility(0);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setPadding(48, 160, 48, 48); root.setFitsSystemWindows(true);
        Button btn = new Button(this);
        btn.setText("Запустить WARP (root)");
        btn.setTextSize(22);
        status = new TextView(this);
        status.setTextSize(16);
        status.setPadding(0, 48, 0, 0);
        btn.setOnClickListener(v -> {
            status.setText("Подключаюсь…");
            startForegroundService(new android.content.Intent(this, KeepAliveService.class));
            new Thread(this::connect).start();
        });
        root.addView(btn);
        Button btnOff = new Button(this);
        btnOff.setText("Отключить туннель");
        btnOff.setTextSize(22);
        btnOff.setOnClickListener(v -> {
            status.setText("Отключаю…");
            new Thread(this::disconnect).start();
        });
        root.addView(btnOff);
        root.addView(status);
        setContentView(root);
    }

    volatile boolean watching = false;

    void disconnect() {
        watching = false;
        stopService(new android.content.Intent(this, KeepAliveService.class));
        try {
            StringBuilder sh = new StringBuilder();
            for (String pkg : APPS) {
                try {
                    int uid = getPackageManager().getApplicationInfo(pkg, 0).uid;
                    sh.append("ip rule del uidrange ").append(uid).append("-").append(uid)
                      .append(" lookup 51820 2>/dev/null; ");
                } catch (Exception ignored) {}
            }
            sh.append("ip rule del pref 12500 lookup 51821 2>/dev/null; ");
            sh.append("ip route flush table 51820 2>/dev/null; ip route flush table 51821 2>/dev/null; ip link del warp 2>/dev/null; echo done");
            su(sh.toString());
            runOnUiThread(() -> status.setText("Не подключено"));
        } catch (Exception e) {
            runOnUiThread(() -> status.setText("Ошибка отключения: " + e.getMessage()));
        }
    }

    String su(String script) throws Exception {
        String suPath = "su";
        for (String cand : new String[]{"/system/bin/su", "/system/xbin/su",
                "/sbin/su", "/debug_ramdisk/su", "/data/adb/magisk/magisk", "/data/adb/ap/bin/su", "/data/adb/ksu/bin/su"}) {
            if (new File(cand).exists()) { suPath = cand; break; }
        }
        Process p = Runtime.getRuntime().exec(new String[]{suPath, "-c", script});
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line; while ((line = r.readLine()) != null) sb.append(line).append("\n");
        }
        p.waitFor();
        return sb.toString();
    }

    void connect() {
        try {
            SharedPreferences prefs = getSharedPreferences("warp", MODE_PRIVATE);
            if (!prefs.contains("privateKey")) register(prefs);
            // extract wg binary
            File wg = new File(getFilesDir(), "wg");
            try (InputStream in = getAssets().open("wg");
                 FileOutputStream out = new FileOutputStream(wg)) {
                in.transferTo(out);
            }
            // download RU-blocked prefixes (antifilter) for split tunneling of sites
            try {
                okhttp3.OkHttpClient client = new okhttp3.OkHttpClient.Builder()
                    .connectTimeout(5, java.util.concurrent.TimeUnit.SECONDS)
                    .readTimeout(15, java.util.concurrent.TimeUnit.SECONDS).build();
                StringBuilder bl = new StringBuilder();
                for (String url : new String[]{
                    "https://antifilter.download/list/ipsum.lst",
                    "https://community.antifilter.download/list/community.lst"}) {
                    try (okhttp3.Response r = client.newCall(
                            new okhttp3.Request.Builder().url(url).build()).execute()) {
                        for (String line : r.body().string().split("\n")) {
                            line = line.trim();
                            if (line.matches("\\d+\\.\\d+\\.\\d+\\.\\d+/\\d+")) {
                                String[] parts = line.split("[./]");
                                bl.append(parts[0]).append(".").append(parts[1])
                                  .append(".0.0/16\n");
                            }
                        }
                    } catch (Exception ignored) {}
                }
                try (FileOutputStream out = new FileOutputStream(
                        new File(getFilesDir(), "blocked.lst"))) {
                    out.write(bl.toString().getBytes());
                }
            } catch (Exception ignored) {}
            List<Integer> uids = new ArrayList<>();
            for (String pkg : APPS) {
                try {
                    ApplicationInfo ai = getPackageManager().getApplicationInfo(pkg, 0);
                    uids.add(ai.uid);
                } catch (Exception ignored) {}
            }
            for (int attempt = 0; attempt < ENDPOINTS.length; attempt++) {
                String ep = ENDPOINTS[(endpointIdx + attempt) % ENDPOINTS.length];
                StringBuilder sh = new StringBuilder();
                sh.append("mkdir -p /data/local/tmp/warproot; ");
                sh.append("cp ").append(wg.getAbsolutePath()).append(" /data/local/tmp/warproot/wg; ");
                sh.append("chmod 755 /data/local/tmp/warproot/wg; ");
                sh.append("echo '").append(prefs.getString("privateKey", ""))
                  .append("' > /data/local/tmp/warproot/priv; chmod 600 /data/local/tmp/warproot/priv; ");
                sh.append("ip link del warp 2>/dev/null; sleep 1; ");
                sh.append("ip link add warp type wireguard; ");
                sh.append("/data/local/tmp/warproot/wg set warp private-key /data/local/tmp/warproot/priv peer ")
                  .append(prefs.getString("peerKey", ""))
                  .append(" endpoint ").append(ep)
                  .append(" allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 25; ");
                sh.append("rm -f /data/local/tmp/warproot/priv; ");
                sh.append("ip addr add ").append(prefs.getString("addr4", "172.16.0.2/32")).append(" dev warp; ");
                sh.append("ip link set mtu 1280 dev warp; ip link set up dev warp; ");
                sh.append("ip route flush table 51820 2>/dev/null; ip route add default dev warp table 51820; ");
                for (int uid : uids) {
                    sh.append("ip rule del uidrange ").append(uid).append("-").append(uid)
                      .append(" lookup 51820 2>/dev/null; ");
                    sh.append("ip rule add pref 12400 uidrange ").append(uid).append("-").append(uid)
                      .append(" lookup 51820; ");
                }
                // sites: blocked prefixes for everyone else
                sh.append("cp ").append(new File(getFilesDir(), "blocked.lst").getAbsolutePath())
                  .append(" /data/local/tmp/warproot/blocked.lst 2>/dev/null; ");
                sh.append("ip route flush table 51821 2>/dev/null; ");
                sh.append("sort -u /data/local/tmp/warproot/blocked.lst | while read p; do echo \"route add $p dev warp table 51821\"; done | ip -batch - 2>/dev/null; ");
                sh.append("ip rule del pref 12500 lookup 51821 2>/dev/null; ");
                sh.append("ip rule add pref 12500 lookup 51821; ");
                su(sh.toString());
                for (int i = 0; i < 8; i++) {
                    Thread.sleep(1000);
                    String out = su("ping -c1 -W2 -I warp 1.1.1.1 >/dev/null 2>&1 && echo OK");
                    if (out.contains("OK")) {
                        endpointIdx = (endpointIdx + attempt) % ENDPOINTS.length;
                        runOnUiThread(() -> status.setText("WARP работает (" + ep + ")"));
                        watch(prefs);
                        return;
                    }
                }
                runOnUiThread(() -> status.setText("Подключаюсь…"));
            }
            // all failed: new config, keep trying silently
            try { prefs.edit().clear().apply(); register(prefs); }
            catch (Exception ignored) { Thread.sleep(5000); }
            endpointIdx = 0;
            connect();
        } catch (Exception e) {
            runOnUiThread(() -> status.setText("Подключаюсь…"));
            try { Thread.sleep(5000); } catch (InterruptedException ignored) {}
            connect();
        }
    }

    void watch(SharedPreferences prefs) {
        watching = true;
        int fails = 0;
        while (watching) {
            try {
                Thread.sleep(15000);
                String out = su("ping -c1 -W3 -I warp 1.1.1.1 >/dev/null 2>&1 && echo OK");
                if (out.contains("OK")) fails = 0;
                else if (++fails >= 2) {
                    runOnUiThread(() -> status.setText("Подключаюсь…"));
                    endpointIdx = (endpointIdx + 1) % ENDPOINTS.length;
                    connect();
                    return;
                }
            } catch (Exception e) { return; }
        }
    }

    // X25519 keypair via WireGuard keys: use BouncyCastle-free curve25519 from Android KeyStore is
    // unavailable, so generate with pure Java implementation below.
    void register(SharedPreferences prefs) throws Exception {
        byte[] priv = new byte[32];
        new java.security.SecureRandom().nextBytes(priv);
        priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
        byte[] pub = Curve25519.publicKey(priv);
        String privB64 = android.util.Base64.encodeToString(priv, android.util.Base64.NO_WRAP);
        String pubB64 = android.util.Base64.encodeToString(pub, android.util.Base64.NO_WRAP);
        JSONObject body = new JSONObject();
        body.put("key", pubB64);
        body.put("install_id", "");
        body.put("fcm_token", "");
        body.put("tos", Instant.now().toString());
        body.put("model", "Android");
        body.put("serial_number", "");
        body.put("locale", "ru_RU");
        body.put("type", "Android");
        okhttp3.OkHttpClient client = new okhttp3.OkHttpClient();
        okhttp3.Request req = new okhttp3.Request.Builder()
            .url("https://api.cloudflareclient.com/v0a5641/reg")
            .header("User-Agent", "okhttp/3.12.1")
            .header("CF-Client-Version", "a-6.33-3596")
            .post(okhttp3.RequestBody.create(body.toString(),
                okhttp3.MediaType.parse("application/json")))
            .build();
        String respText;
        try (okhttp3.Response r = client.newCall(req).execute()) {
            respText = r.body().string();
        }
        JSONObject resp = new JSONObject(respText);
        JSONObject cfg = resp.getJSONObject("config");
        JSONObject peer = cfg.getJSONArray("peers").getJSONObject(0);
        JSONObject addrs = cfg.getJSONObject("interface").getJSONObject("addresses");
        prefs.edit()
            .putString("privateKey", privB64)
            .putString("peerKey", peer.getString("public_key"))
            .putString("addr4", addrs.getString("v4") + "/32")
            .apply();
    }
}
