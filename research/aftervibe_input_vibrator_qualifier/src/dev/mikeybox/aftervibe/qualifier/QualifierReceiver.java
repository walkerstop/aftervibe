package dev.mikeybox.aftervibe.qualifier;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/** Explicit shell entry point that remains independent of Quest window-manager state. */
public final class QualifierReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        PendingResult pending = goAsync();
        new Thread(() -> {
            try {
                String result = QualifierRunner.run(context, intent);
                pending.setResultCode(Activity.RESULT_OK);
                pending.setResultData(result);
            } catch (Throwable error) {
                Log.e(QualifierRunner.TAG, "FAIL", error);
                pending.setResultCode(Activity.RESULT_CANCELED);
                pending.setResultData(error.toString());
            } finally {
                pending.finish();
            }
        }, "aftervibe-qualifier").start();
    }
}
