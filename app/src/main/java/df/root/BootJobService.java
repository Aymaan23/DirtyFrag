package df.root;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.PowerManager;
import android.util.Log;

/**
 * Auto-root on boot. Safety rules learned in the field:
 *  - A failed run disables the receiver; the user re-enables it in the app.
 *  - A run that dies mid-way leaves an attempt marker behind; three unresolved
 *    attempts inside five minutes pause autorun until the user resumes it from
 *    the Autorun card (#235). A boot that confirms su clears the marker, so
 *    healthy auto-soft-reboot cycles never trip the pause.
 *  - Soft reboot at boot only ever happens when the user explicitly opted in
 *    on the Autorun card (same as pre-3.2 behaviour).
 *
 * Since upstream 3.2 the exploit binary no longer takes a soft-reboot flag:
 * the LKM execs "bootstrap", which reads soft_reboot / su_manager /
 * disable_modules directly out of the device-encrypted prefs at
 * /data/user_de/0/df.root/shared_prefs/dfroot.xml. This job therefore mirrors
 * the user's choice into that key before starting the run.
 */
public class BootJobService extends JobService implements IReporter {
    private static final String TAG = "dfroot";

    private static final int PAUSE_AFTER = 3;
    private static final long PAUSE_WINDOW_MS = 5 * 60 * 1000L;
    private static final String PREF_AUTORUN_ATTEMPTS  = "autorun_attempts";
    private static final String PREF_AUTORUN_WINDOW    = "autorun_window_start";
    private static final String PREF_AUTORUN_PAUSED    = "autorun_paused";
    private static final String PREF_AUTORUN_PAUSED_AT = "autorun_paused_at";

    @Override
    public void report(String msg) {
        Log.i(TAG, msg.trim());
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        // Nothing can take the shellcode's /dev/df mutex a second time (see RootState), so a run
        // started here would only hold a wakelock while it polls nodes that cannot move. Saying
        // "already hooked, skipping" hides the one case a user needs in logcat: a boot that was
        // hooked and never got a root.
        if (RootState.hooked()) {
            Log.i(TAG, "boot: /dev/df present, "
                    + (D2Writer.suPresent() ? "su present - already rooted this boot"
                                           : "no su appeared - hooked this boot without root")
                    + "; skipping, the hook cannot run twice in one boot");
            return false;
        }
        Log.i(TAG, "boot: delayed autorun job started");
        final Context deCtx = createDeviceProtectedStorageContext();
        final SharedPreferences bootSp = deCtx.getSharedPreferences("dfroot", Context.MODE_PRIVATE);
        if (!bootSp.getBoolean("expert_mode", false)) {
            Log.i(TAG, "boot: expert mode off - autorun skipped");
            return false;
        }
        if (bootSp.getBoolean(PREF_AUTORUN_PAUSED, false)) {
            Log.i(TAG, "boot: autorun paused after repeated crash reboots - skipping, "
                    + "resume from the Autorun card");
            return false;
        }
        int attempts = recordAttempt(bootSp);
        if (attempts >= PAUSE_AFTER) {
            Log.i(TAG, "boot: pausing autorun - disabling the receiver until the user resumes");
            getPackageManager().setComponentEnabledSetting(
                    new ComponentName(this, BootReceiver.class),
                    PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP);
        }
        boolean autoSoftReboot = bootSp.getBoolean("auto_soft_reboot", false);
        bootSp.edit().putBoolean("soft_reboot", autoSoftReboot).apply();

        // JobService keeps the process alive outside BroadcastReceiver's 60-second limit. Keep a
        // wakelock as well because the exploit cannot be allowed to suspend part-way through.
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        PowerManager.WakeLock wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "dfroot:boot");
        wl.acquire();
        new Thread(() -> {
            try {
                boolean ok = false;
                try {
                    int rc = ExploitRunner.run(deCtx, this);
                    Log.i(TAG, "boot: exploit rc=" + rc);
                    ok = rc == 0;
                } catch (Exception e) {
                    Log.e(TAG, "boot: exploit exception", e);
                } finally {
                    wl.release();
                }
                if (ok) armD2Vault(deCtx);
                if (ok) {
                    // KernelSU may bind su solely into the caller's mount namespace, so requiring
                    // this app to see /system/bin/su falsely counts healthy boots.
                    clearAttempts(bootSp);
                    Log.i(TAG, "boot: attempt resolved - exploit completed, crash counter cleared");
                } else {
                    Log.i(TAG, "boot: failed - disabling autorun interlock");
                    clearAttempts(bootSp);
                    getPackageManager().setComponentEnabledSetting(
                            new ComponentName(this, BootReceiver.class),
                            PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                            PackageManager.DONT_KILL_APP);
                }
            } finally {
                jobFinished(params, false);
            }
        }, "dfroot-boot").start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        // Do not reschedule a possibly half-completed one-shot kernel hook in the same boot.
        // The unresolved attempt marker remains for the normal crash-loop interlock.
        Log.w(TAG, "boot: autorun job stopped before completion; not retrying in this boot");
        return false;
    }

    private int recordAttempt(SharedPreferences sp) {
        long now = System.currentTimeMillis();
        int attempts = sp.getInt(PREF_AUTORUN_ATTEMPTS, 0);
        long windowStart = sp.getLong(PREF_AUTORUN_WINDOW, 0);
        if (attempts <= 0 || now - windowStart > PAUSE_WINDOW_MS) {
            attempts = 1;
            windowStart = now;
        } else {
            attempts++;
        }
        sp.edit()
                .putInt(PREF_AUTORUN_ATTEMPTS, attempts)
                .putLong(PREF_AUTORUN_WINDOW, windowStart)
                .apply();
        Log.i(TAG, "boot: autorun attempt " + attempts + "/" + PAUSE_AFTER + " recorded");
        if (attempts >= PAUSE_AFTER) {
            sp.edit()
                    .putBoolean(PREF_AUTORUN_PAUSED, true)
                    .putLong(PREF_AUTORUN_PAUSED_AT, now)
                    .apply();
            Log.i(TAG, "boot: " + attempts + " unresolved attempts inside the window - "
                    + "pausing autorun until the user resumes it");
        }
        return attempts;
    }

    private void clearAttempts(SharedPreferences sp) {
        sp.edit()
                .putInt(PREF_AUTORUN_ATTEMPTS, 0)
                .putLong(PREF_AUTORUN_WINDOW, 0)
                .apply();
    }

    private void armD2Vault(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences("dfroot", Context.MODE_PRIVATE);
        if (!sp.getBoolean("d2_auto", false)) return;
        if (!D2Status.read(ctx).supported) {
            Log.i(TAG, "boot: d2 re-arm skipped - this firmware does not gate download mode");
            return;
        }
        try {
            for (int i = 0; i < 10 && !D2Writer.suPresent(); i++) Thread.sleep(3000L);
            D2Writer.Vault v = D2Writer.status(ctx);
            if (!v.ok) {
                Log.i(TAG, "boot: d2 re-arm skipped, vault unreadable: " + v.state);
                return;
            }
            if (v.atCommand == 1) {
                Log.i(TAG, "boot: d2 already authorised, nothing to write");
                return;
            }
            v = D2Writer.authorize(ctx);
            Log.i(TAG, "boot: d2 re-arm " + v.state
                    + (v.ok ? " at_command=" + v.atCommand : " - " + v.detail));
        } catch (Exception e) {
            Log.e(TAG, "boot: d2 re-arm threw", e);
        }
    }
}
