package dev.mikeybox.aftervibe.qualifier;

import android.content.Context;
import android.content.Intent;
import android.hardware.input.InputManager;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.util.Log;
import android.view.InputDevice;

/** Runs the bounded qualifier without depending on an Activity or display state. */
final class QualifierRunner {
    static final String TAG = "AVQUAL";
    private static final String TARGET = "Codex uinput FF normal qualifier";

    private QualifierRunner() {}

    private static InputDevice waitForTarget(InputManager manager) throws InterruptedException {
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

    static String run(Context context, Intent intent) throws Exception {
        InputManager manager = (InputManager) context.getSystemService(Context.INPUT_SERVICE);
        InputDevice device = waitForTarget(manager);
        if (device == null) throw new IllegalStateException("target input absent");
        Vibrator vibrator = device.getVibrator();
        if (vibrator == null || !vibrator.hasVibrator()) {
            throw new IllegalStateException("target has no vibrator id=" + device.getId());
        }
        boolean rapid = intent.getBooleanExtra("rapid", false);
        int limit = rapid ? 100_000 : 64;
        int count = Math.max(1, Math.min(limit, intent.getIntExtra("count", 1)));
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
        String result = "PASS requests=" + count + " rapid=" + rapid
                + " cancel=true deviceId=" + device.getId();
        Log.i(TAG, result);
        return result;
    }
}
