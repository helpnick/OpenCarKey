package com.opencarkey.watch;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.SharedPreferences;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Minimal OpenCarKey client for round 320x320 Android 5.1 (API 22) MIPS watches (Amazfit Stratos 3).
 * Pre-configured for device "Door" (58:2A:BD:60:A3:3A) with a solenoid (unlock-only pulse).
 * All dimensions are computed in px relative to screen size so the UI always fits inside the circle.
 */
public class MainActivity extends Activity implements OckBleClient.Listener {

    private static final String PREFS_NAME = "ock_watch_prefs";
    private static final String KEY_NAME = "device_name";
    private static final String KEY_MAC = "mac_address";
    private static final String KEY_PASSWORD = "password";

    private static final long SOLENOID_FLASH_MS = 1200L;

    private SharedPreferences prefs;
    private OckBleClient bleClient;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());

    private LinearLayout rootLayout;
    private LinearLayout statusBar;
    private View statusDot;
    private TextView statusText;
    private Button btnOpen;
    private Button btnSettings;

    private boolean connected = false;
    private boolean doorsLocked = true;
    private boolean flashActive = false;

    private final Runnable endFlashRunnable = new Runnable() {
        @Override
        public void run() {
            flashActive = false;
            doorsLocked = true;
            btnOpen.setBackgroundResource(R.drawable.btn_open);
            btnOpen.setText(R.string.btn_open);
            updateStatusText(connected ? getDeviceName() + ": Ready" : getDeviceName() + ": Offline");
            updateButtonState();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setContentView(R.layout.activity_main);

        prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        bleClient = new OckBleClient(this, this);

        rootLayout = (LinearLayout) findViewById(R.id.root_layout);
        statusBar = (LinearLayout) findViewById(R.id.status_bar);
        statusDot = findViewById(R.id.status_dot);
        statusText = (TextView) findViewById(R.id.status_text);
        btnOpen = (Button) findViewById(R.id.btn_open);
        btnSettings = (Button) findViewById(R.id.btn_settings);

        applyRoundSizing();

        View.OnClickListener settingsClick = new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showSettingsDialog();
            }
        };
        statusBar.setOnClickListener(settingsClick);
        btnSettings.setOnClickListener(settingsClick);

        btnOpen.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (!ensureConnected()) {
                    return;
                }
                updateStatusText(getDeviceName() + ": Opening...");
                bleClient.sendCommand(OckProtocol.CMD_UNLOCK_DOORS);
            }
        });

        updateButtonState();
        loadAndConnect();
    }

    @Override
    protected void onDestroy() {
        uiHandler.removeCallbacks(endFlashRunnable);
        if (bleClient != null) {
            bleClient.disconnect();
        }
        super.onDestroy();
    }

    /**
     * Scales padding, button diameter, and font sizes directly in pixels from min(width, height).
     * Prevents overflow on high-DPI 320x320 round displays such as Amazfit Stratos 3.
     */
    private void applyRoundSizing() {
        DisplayMetrics dm = getResources().getDisplayMetrics();
        int size = Math.min(dm.widthPixels, dm.heightPixels);

        int padH = Math.round(size * 0.10f);
        int padV = Math.round(size * 0.08f);
        rootLayout.setPadding(padH, padV, padH, padV);

        // Status dot + text
        int dotSize = Math.max(8, Math.round(size * 0.032f));
        LinearLayout.LayoutParams dotParams = new LinearLayout.LayoutParams(dotSize, dotSize);
        dotParams.rightMargin = Math.round(size * 0.022f);
        statusDot.setLayoutParams(dotParams);

        statusText.setTextSize(TypedValue.COMPLEX_UNIT_PX, Math.max(12f, size * 0.056f));
        LinearLayout.LayoutParams barParams = (LinearLayout.LayoutParams) statusBar.getLayoutParams();
        barParams.bottomMargin = Math.round(size * 0.045f);
        statusBar.setLayoutParams(barParams);

        // Main huge centered circular OPEN button (~50% of screen diameter)
        int openDiameter = Math.round(size * 0.50f);
        LinearLayout.LayoutParams openParams = new LinearLayout.LayoutParams(openDiameter, openDiameter);
        btnOpen.setLayoutParams(openParams);
        btnOpen.setTextSize(TypedValue.COMPLEX_UNIT_PX, Math.max(15f, size * 0.082f));

        // Compact bottom Setup/Settings pill
        LinearLayout.LayoutParams settingsParams = new LinearLayout.LayoutParams(
                Math.round(size * 0.36f),
                Math.round(size * 0.115f));
        settingsParams.topMargin = Math.round(size * 0.05f);
        btnSettings.setLayoutParams(settingsParams);
        btnSettings.setTextSize(TypedValue.COMPLEX_UNIT_PX, Math.max(11f, size * 0.048f));
    }

    private String getDeviceName() {
        String name = prefs.getString(KEY_NAME, OckProtocol.DEFAULT_DEVICE_NAME);
        return (name == null || name.trim().length() == 0) ? OckProtocol.DEFAULT_DEVICE_NAME : name.trim();
    }

    private String getTargetMac() {
        String mac = prefs.getString(KEY_MAC, OckProtocol.DEFAULT_MAC);
        return mac == null ? "" : mac.trim().toUpperCase();
    }

    private boolean ensureConnected() {
        if (connected) {
            return true;
        }
        String password = prefs.getString(KEY_PASSWORD, "");
        if (password.length() < OckProtocol.MIN_PASSWORD_LENGTH) {
            showSettingsDialog();
            return false;
        }
        loadAndConnect();
        return false;
    }

    private void loadAndConnect() {
        String mac = getTargetMac();
        String password = prefs.getString(KEY_PASSWORD, "");
        bleClient.setCredentials(mac, password);
        if (password.length() < OckProtocol.MIN_PASSWORD_LENGTH) {
            updateStatus(getDeviceName() + ": setup", false);
            return;
        }
        bleClient.connect();
    }

    private void updateStatus(String text, boolean isConnected) {
        this.connected = isConnected;
        if (!flashActive) {
            updateStatusText(text);
        }
        if (statusDot.getBackground() instanceof GradientDrawable) {
            GradientDrawable dot = (GradientDrawable) statusDot.getBackground();
            dot.setColor(isConnected ? 0xFF4CAF50 : 0xFFE53935);
        }
        updateButtonState();
    }

    private void updateStatusText(String text) {
        statusText.setText(text);
    }

    private void updateButtonState() {
        if (flashActive) {
            btnOpen.setAlpha(1.0f);
        } else {
            btnOpen.setAlpha(connected ? 1.0f : 0.55f);
        }
    }

    /**
     * Brief visual confirmation after solenoid pulse.
     * The firmware resets isLocked = true and notifies LOCKED immediately after the pulse,
     * so we never leave the UI stuck in an "unlocked" state.
     */
    private void triggerSolenoidFlash() {
        uiHandler.removeCallbacks(endFlashRunnable);
        flashActive = true;
        btnOpen.setBackgroundResource(R.drawable.btn_open_flash);
        btnOpen.setText("OPENED");
        updateStatusText(getDeviceName() + ": Opened");
        updateButtonState();
        uiHandler.postDelayed(endFlashRunnable, SOLENOID_FLASH_MS);
    }

    private void showSettingsDialog() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(18, 10, 18, 4);

        final EditText passwordInput = new EditText(this);
        passwordInput.setHint("Password (12+ chars)");
        passwordInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        passwordInput.setText(prefs.getString(KEY_PASSWORD, ""));
        layout.addView(passwordInput);

        final EditText macInput = new EditText(this);
        macInput.setHint(OckProtocol.DEFAULT_MAC);
        macInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        macInput.setText(getTargetMac());
        layout.addView(macInput);

        new AlertDialog.Builder(this)
                .setTitle(getDeviceName())
                .setView(layout)
                .setPositiveButton("Connect", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        String pwd = passwordInput.getText().toString().trim();
                        String mac = macInput.getText().toString().trim().toUpperCase();
                        if (mac.length() == 0) {
                            mac = OckProtocol.DEFAULT_MAC;
                        }
                        prefs.edit()
                                .putString(KEY_NAME, getDeviceName())
                                .putString(KEY_PASSWORD, pwd)
                                .putString(KEY_MAC, mac)
                                .apply();
                        loadAndConnect();
                    }
                })
                .setNeutralButton("Scan", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        String pwd = passwordInput.getText().toString().trim();
                        prefs.edit()
                                .putString(KEY_NAME, getDeviceName())
                                .putString(KEY_PASSWORD, pwd)
                                .putString(KEY_MAC, "")
                                .apply();
                        loadAndConnect();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    @Override
    public void onStatusChanged(String status, boolean isConnected) {
        String label = status;
        if ("Locked".equals(status) && doorsLocked) {
            label = getDeviceName() + ": Ready";
        } else if ("Ready".equals(status)) {
            label = getDeviceName() + ": Ready";
        } else if ("Offline".equals(status)) {
            label = getDeviceName() + ": Offline";
        }
        updateStatus(label, isConnected);
    }

    @Override
    public void onDoorStateChanged(boolean locked) {
        this.doorsLocked = locked;
        if (!locked) {
            // Solenoid fired — flash briefly, then return to locked/ready
            triggerSolenoidFlash();
        } else {
            // Firmware solenoid patch confirmed LOCKED after pulse
            if (!flashActive) {
                updateStatusText(connected ? getDeviceName() + ": Ready" : getDeviceName() + ": Offline");
            }
            updateButtonState();
        }
    }

    @Override
    public void onProtocolVersion(String version) {
        if (OckProtocol.PROTOCOL_VERSION.equals(version) && connected && !flashActive) {
            updateStatusText(getDeviceName() + ": V5 OK");
        }
    }

    @Override
    public void onFeaturesReceived(int bitmask) {
        // Device is unlock-only solenoid; button always stays available when connected.
        updateButtonState();
    }

    @Override
    public void onAuthFailed() {
        flashActive = false;
        uiHandler.removeCallbacks(endFlashRunnable);
        btnOpen.setBackgroundResource(R.drawable.btn_open);
        btnOpen.setText(R.string.btn_open);
        updateStatusText(getDeviceName() + ": Auth fail");
    }

    @Override
    public void onDeviceFound(String macAddress, String advertisedName) {
        prefs.edit().putString(KEY_MAC, macAddress).apply();
    }
}
