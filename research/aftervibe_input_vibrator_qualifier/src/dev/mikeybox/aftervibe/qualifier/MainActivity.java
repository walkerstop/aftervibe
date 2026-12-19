package dev.mikeybox.aftervibe.qualifier;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;

/** Makes bounded normal vibration requests against the exact qualifier input device. */
public final class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        new Thread(this::runQualifier, "aftervibe-qualifier-activity").start();
    }

    private void runQualifier() {
        try {
            QualifierRunner.run(this, getIntent());
        } catch (Throwable error) {
            Log.e(QualifierRunner.TAG, "FAIL", error);
        } finally {
            runOnUiThread(this::finish);
        }
    }
}
