package dev.mikeybox.aftervibe.qualifier;

import android.app.Activity;
import android.hardware.input.InputManager;
import android.os.Bundle;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.util.Log;
import android.view.InputDevice;

/** Makes bounded normal vibration requests against the exact qualifier input device. */
public final class MainActivity extends Activity {
    private static final String TAG = "AVQUAL";
    private static final String TARGET = "Codex uinput FF normal qualifier";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        new Thread(this::runQualifier, "aftervibe-qualifier").start();
    }

    private InputDevice waitForTarget(InputManager manager) throws InterruptedException {
        long deadline = System.nanoTime() + 10_000_000_000L;
        while (System.nanoTime() < deadline) {
            for (int id : manager.getInputDeviceIds()) {
                InputDevice device = manager.getInputDevice(id);
                if (device != null && TARGET.equals(device.getName())) return device;
            }
            Thread.sleep(50);
        }
        return null;
    }

    private void runQualifier() {
        try {
            InputManager manager = (InputManager) getSystemService(INPUT_SERVICE);
            InputDevice device = waitForTarget(manager);
            if (device == null) throw new IllegalStateException("target input absent");
            Vibrator vibrator = device.getVibrator();
            if (vibrator == null || !vibrator.hasVibrator()) {
                throw new IllegalStateException("target has no vibrator id=" + device.getId());
            }
            boolean rapid = getIntent().getBooleanExtra("rapid", false);
            int limit = rapid ? 100_000 : 64;
            int count = Math.max(1, Math.min(limit, getIntent().getIntExtra("count", 1)));
            Log.i(TAG, "READY deviceId=" + device.getId() + " name=" + device.getName()
                    + " count=" + count + " rapid=" + rapid);
            for (int index = 0; index < count; index++) {
                int amplitude = rapid ? 1 + (index % 254) : 32 + (index % 160);
                long duration = rapid ? 1 + (index % 10) : 120 + index;
                vibrator.vibrate(VibrationEffect.createOneShot(duration, amplitude));
                if (rapid) {
                    if ((index + 1) % 1000 == 0) {
                        Log.i(TAG, "PROGRESS requests=" + (index + 1));
                    }
                } else {
                    Thread.sleep(180);
                    vibrator.cancel();
                    Thread.sleep(70);
                }
            }
            vibrator.cancel();
            Log.i(TAG, "PASS requests=" + count + " rapid=" + rapid
                    + " cancel=true deviceId=" + device.getId());
        } catch (Throwable error) {
            Log.e(TAG, "FAIL", error);
        } finally {
            runOnUiThread(this::finish);
        }
    }
}
