package com.opencarkey.watch;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.SharedPreferences;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Minimal OpenCarKey client for round 320x320 Android 5.1 (API 22) MIPS devices.
 * Pure Java, zero third-party dependencies.
 * Three large buttons: Lock, Unlock, Trunk.
 */
public class MainActivity extends Activity implements OckBleClient.Listener {

    private static final String PREFS_NAME = "ock_watch_prefs";
    private static final String KEY_MAC = "mac_address";
    private static final String KEY_PASSWORD = "password";

    private SharedPreferences prefs;
    private OckBleClient bleClient;

    private View statusDot;
    private TextView statusText;
    private Button btnLock;
    private Button btnUnlock;
    private Button btnTrunk;

    private boolean doorsLocked = true;
    private boolean connected = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setContentView(R.layout.activity_main);

        prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        bleClient = new OckBleClient(this, this);

        statusDot = findViewById(R.id.status_dot);
        statusText = (TextView) findViewById(R.id.status_text);
        btnLock = (Button) findViewById(R.id.btn_lock);
        btnUnlock = (Button) findViewById(R.id.btn_unlock);
        btnTrunk = (Button) findViewById(R.id.btn_trunk);

        View statusBar = findViewById(R.id.status_bar);
        statusBar.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showSettingsDialog();
            }
        });

        btnLock.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (!ensureConnected()) {
                    return;
                }
                bleClient.sendCommand(OckProtocol.CMD_LOCK_DOORS);
            }
        });

        btnUnlock.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (!ensureConnected()) {
                    return;
                }
                bleClient.sendCommand(OckProtocol.CMD_UNLOCK_DOORS);
            }
        });

        btnTrunk.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (!ensureConnected()) {
                    return;
                }
                bleClient.sendCommand(OckProtocol.CMD_OPEN_TRUNK);
                statusText.setText("Trunk sent");
            }
        });

        updateButtonStates();
        loadAndConnect();
    }

    @Override
    protected void onDestroy() {
        if (bleClient != null) {
            bleClient.disconnect();
        }
        super.onDestroy();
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
        String mac = prefs.getString(KEY_MAC, "");
        String password = prefs.getString(KEY_PASSWORD, "");
        bleClient.setCredentials(mac, password);
        if (password.length() < OckProtocol.MIN_PASSWORD_LENGTH) {
            updateStatus("Tap: setup", false);
            return;
        }
        bleClient.connect();
    }

    private void updateStatus(String text, boolean isConnected) {
        this.connected = isConnected;
        statusText.setText(text);
        if (statusDot.getBackground() instanceof GradientDrawable) {
            GradientDrawable dot = (GradientDrawable) statusDot.getBackground();
            dot.setColor(isConnected ? 0xFF4CAF50 : 0xFFE53935);
        }
        updateButtonStates();
    }

    private void updateButtonStates() {
        btnLock.setAlpha(connected ? (doorsLocked ? 0.65f : 1.0f) : 0.45f);
        btnUnlock.setAlpha(connected ? (doorsLocked ? 1.0f : 0.65f) : 0.45f);
        btnTrunk.setAlpha(connected ? 1.0f : 0.45f);
    }

    private void showSettingsDialog() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 16, 24, 8);

        final EditText passwordInput = new EditText(this);
        passwordInput.setHint("Password (min 12 chars)");
        passwordInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        passwordInput.setText(prefs.getString(KEY_PASSWORD, ""));
        layout.addView(passwordInput);

        final EditText macInput = new EditText(this);
        macInput.setHint("MAC (optional, auto-scan)");
        macInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        macInput.setText(prefs.getString(KEY_MAC, ""));
        layout.addView(macInput);

        new AlertDialog.Builder(this)
                .setTitle("OpenCarKey")
                .setView(layout)
                .setPositiveButton("Connect", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        String pwd = passwordInput.getText().toString().trim();
                        String mac = macInput.getText().toString().trim().toUpperCase();
                        prefs.edit()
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
        updateStatus(status, isConnected);
    }

    @Override
    public void onDoorStateChanged(boolean locked) {
        this.doorsLocked = locked;
        updateButtonStates();
    }

    @Override
    public void onProtocolVersion(String version) {
        if (OckProtocol.PROTOCOL_VERSION.equals(version) && connected) {
            statusText.setText(doorsLocked ? "V5 Locked" : "V5 Open");
        }
    }

    @Override
    public void onFeaturesReceived(int bitmask) {
        boolean hasTrunk = (bitmask & OckProtocol.FEATURE_TRUNK_OPEN) != 0;
        btnTrunk.setEnabled(hasTrunk);
        btnTrunk.setAlpha(hasTrunk && connected ? 1.0f : 0.3f);
    }

    @Override
    public void onAuthFailed() {
        statusText.setText("Auth fail");
    }

    @Override
    public void onDeviceFound(String macAddress, String advertisedName) {
        prefs.edit().putString(KEY_MAC, macAddress).apply();
    }
}
