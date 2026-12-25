package dev.walzer32.probe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public final class MainActivity extends Activity {
    private static native int calculate(int a, int b);

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        view.setTextSize(20);
        view.setPadding(48, 120, 48, 48);
        String path = getApplicationInfo().nativeLibraryDir;
        try {
            System.loadLibrary("abiprobe");
            int result = calculate(6, 7);
            String message = (result == 42 ? "PASS" : "FAIL") + " result=" + result
                    + " host64=" + android.os.Process.is64Bit() + " lib=" + path;
            Log.i("Walzer32Probe", message);
            view.setText(message);
        } catch (LinkageError failure) {
            Log.e("Walzer32Probe", "FAIL lib=" + path, failure);
            view.setText(failure.toString());
        }
        setContentView(view);
    }
}
