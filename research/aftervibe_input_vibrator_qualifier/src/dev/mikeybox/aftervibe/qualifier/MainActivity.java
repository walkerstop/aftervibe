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
            int count = Math.max(1, Math.min(64, getIntent().getIntExtra("count", 1)));
            Log.i(TAG, "READY deviceId=" + device.getId() + " name=" + device.getName()
                    + " count=" + count);
            for (int index = 0; index < count; index++) {
                int amplitude = 32 + (index % 160);
                vibrator.vibrate(VibrationEffect.createOneShot(120 + index, amplitude));
                Thread.sleep(180);
                vibrator.cancel();
                Thread.sleep(70);
            }
            Log.i(TAG, "PASS requests=" + count + " cancel=true deviceId=" + device.getId());
        } catch (Throwable error) {
            Log.e(TAG, "FAIL", error);
        } finally {
            runOnUiThread(this::finish);
        }
    }
}
