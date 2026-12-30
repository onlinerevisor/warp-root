package ru.evgenij.warproot;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.os.PowerManager;

public class KeepAliveService extends Service {
    PowerManager.WakeLock wl;

    @Override public void onCreate() {
        super.onCreate();
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(
            "warp", "WARP root", NotificationManager.IMPORTANCE_LOW));
        Notification n = new Notification.Builder(this, "warp")
            .setContentTitle("WARP root работает")
            .setContentText("Туннель включён")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build();
        startForeground(1, n);
        PowerManager pm = getSystemService(PowerManager.class);
        wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "warproot:keep");
        wl.acquire();
    }

    @Override public int onStartCommand(Intent i, int flags, int id) {
        return START_STICKY;
    }

    @Override public void onDestroy() {
        if (wl != null && wl.isHeld()) wl.release();
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent i) { return null; }
}
