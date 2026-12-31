package df.root;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/** Schedules auto-root after boot without holding a broadcast open during the exploit. */
public class BootReceiver extends BroadcastReceiver {
    private static final String TAG = "dfroot";
    private static final int BOOT_JOB_ID = 1001;
    private static final long SETTLE_DELAY_MS = 30_000L;
    private static final long START_DEADLINE_MS = 120_000L;

    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        JobInfo job = new JobInfo.Builder(
                BOOT_JOB_ID, new ComponentName(context, BootJobService.class))
                .setMinimumLatency(SETTLE_DELAY_MS)
                .setOverrideDeadline(START_DEADLINE_MS)
                .build();
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        if (scheduler == null || scheduler.schedule(job) != JobScheduler.RESULT_SUCCESS) {
            Log.e(TAG, "boot: failed to schedule delayed autorun job");
            return;
        }
        Log.i(TAG, "boot: autorun job scheduled with a 30-second settle delay");
    }
}
