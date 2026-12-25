package com.opencarkey.watch;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCallback;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattDescriptor;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelUuid;

import java.lang.reflect.Method;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Queue;

/**
 * Minimal, dependency-free BLE GATT client for Android 5.1 (API 22).
 * Handles:
 *  - Scanning by Service UUID (0000ffe0-...) or scrambled OCK_ name prefix
 *  - Connecting + requesting MTU 64 (payloads are 33+ bytes)
 *  - Service discovery (+ hidden gatt.refresh() fallback if ffe2 is missing)
 *  - Enabling CCCD notifications on ffe1
 *  - Reading session info (16B nonce + 4B uint32 LE counter) from ffe2
 *  - Serialized FIFO GATT operation queue (Android 5.1 requires 1 pending op at a time)
 *  - Authenticated command writes signed with HMAC-SHA256
 */
public final class OckBleClient {

    public interface Listener {
        void onStatusChanged(String status, boolean connected);
        void onDoorStateChanged(boolean locked);
        void onProtocolVersion(String version);
        void onFeaturesReceived(int bitmask);
        void onAuthFailed();
        void onDeviceFound(String macAddress, String advertisedName);
    }

    private static final long SCAN_TIMEOUT_MS = 12000L;
    private static final long OP_TIMEOUT_MS = 5000L;
    private static final long BT_ENABLE_TIMEOUT_MS = 8000L;

    private final Context appContext;
    private final Listener listener;
    private final Handler mainHandler;
    private final BluetoothAdapter bluetoothAdapter;

    private BluetoothLeScanner scanner;
    private boolean scanning = false;
    private boolean connected = false;
    private boolean gattBusy = false;
    private boolean refreshedCacheOnce = false;
    private boolean sessionReadQueued = false;
    private boolean btReceiverRegistered = false;
    private boolean pendingConnect = false;
    private boolean pendingScan = false;

    private BluetoothGatt gatt;
    private BluetoothGattCharacteristic cmdChar;
    private BluetoothGattCharacteristic sessionChar;

    private OckCrypto.Session session;
    private byte[] sharedSecret;
    private String targetMac;
    private String lastProtocolVersion;

    private final Queue<Runnable> opQueue = new LinkedList<Runnable>();
    private final Runnable opTimeoutRunnable = new Runnable() {
        @Override
        public void run() {
            gattBusy = false;
            runNextOp();
        }
    };
    private final Runnable stopScanRunnable = new Runnable() {
        @Override
        public void run() {
            if (scanning) {
                stopScan();
                if (!connected) {
                    notifyStatus("Not found", false);
                }
            }
        }
    };
    private final Runnable btEnableTimeoutRunnable = new Runnable() {
        @Override
        public void run() {
            pendingConnect = false;
            pendingScan = false;
            unregisterBtReceiver();
            if (bluetoothAdapter == null || !bluetoothAdapter.isEnabled()) {
                notifyStatus("BT OFF", false);
            }
        }
    };
    private final BroadcastReceiver btStateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!BluetoothAdapter.ACTION_STATE_CHANGED.equals(intent.getAction())) {
                return;
            }
            int state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR);
            if (state == BluetoothAdapter.STATE_ON) {
                mainHandler.removeCallbacks(btEnableTimeoutRunnable);
                unregisterBtReceiver();
                final boolean doConnect = pendingConnect;
                final boolean doScan = pendingScan;
                pendingConnect = false;
                pendingScan = false;
                // Give Android 5.1 BLE stack a moment to finish coming up after radio turns on
                mainHandler.postDelayed(new Runnable() {
                    @Override
                    public void run() {
                        if (doConnect) {
                            connect();
                        } else if (doScan) {
                            startScan();
                        }
                    }
                }, 400L);
            }
        }
    };

    public OckBleClient(Context context, Listener listener) {
        this.appContext = context.getApplicationContext();
        this.listener = listener;
        this.mainHandler = new Handler(Looper.getMainLooper());
        BluetoothManager manager =
                (BluetoothManager) appContext.getSystemService(Context.BLUETOOTH_SERVICE);
        this.bluetoothAdapter = manager != null ? manager.getAdapter() : null;
    }

    public boolean isConnected() {
        return connected;
    }

    public void setCredentials(String macAddress, String password) {
        this.targetMac = macAddress != null ? macAddress.trim().toUpperCase() : "";
        if (password != null && password.length() >= OckProtocol.MIN_PASSWORD_LENGTH) {
            try {
                this.sharedSecret = OckCrypto.deriveSharedSecret(password.trim());
            } catch (GeneralSecurityException e) {
                this.sharedSecret = null;
            }
        } else {
            this.sharedSecret = null;
        }
    }

    private void requestBluetoothEnable(boolean connectAfter, boolean scanAfter) {
        pendingConnect = connectAfter;
        pendingScan = scanAfter;
        if (!btReceiverRegistered) {
            appContext.registerReceiver(btStateReceiver, new IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED));
            btReceiverRegistered = true;
        }
        mainHandler.removeCallbacks(btEnableTimeoutRunnable);
        mainHandler.postDelayed(btEnableTimeoutRunnable, BT_ENABLE_TIMEOUT_MS);
        notifyStatus("BT ON...", false);
        try {
            if (!bluetoothAdapter.enable()) {
                pendingConnect = false;
                pendingScan = false;
                mainHandler.removeCallbacks(btEnableTimeoutRunnable);
                unregisterBtReceiver();
                notifyStatus("BT OFF", false);
            }
        } catch (SecurityException e) {
            pendingConnect = false;
            pendingScan = false;
            mainHandler.removeCallbacks(btEnableTimeoutRunnable);
            unregisterBtReceiver();
            notifyStatus("BT denied", false);
        }
    }

    private void unregisterBtReceiver() {
        if (btReceiverRegistered) {
            try {
                appContext.unregisterReceiver(btStateReceiver);
            } catch (Exception ignored) {
            }
            btReceiverRegistered = false;
        }
    }

    public void connect() {
        if (bluetoothAdapter == null) {
            notifyStatus("No BT", false);
            return;
        }
        if (sharedSecret == null) {
            notifyStatus("Set pwd (12+)", false);
            return;
        }
        if (!bluetoothAdapter.isEnabled()) {
            requestBluetoothEnable(true, false);
            return;
        }
        disconnectInternal(false);

        if (targetMac != null && targetMac.length() > 0) {
            try {
                BluetoothDevice device = bluetoothAdapter.getRemoteDevice(targetMac);
                connectToDevice(device);
                return;
            } catch (IllegalArgumentException e) {
                notifyStatus("Bad MAC", false);
                return;
            }
        }

        startScan();
    }

    public void disconnect() {
        pendingConnect = false;
        pendingScan = false;
        mainHandler.removeCallbacks(btEnableTimeoutRunnable);
        unregisterBtReceiver();
        disconnectInternal(true);
    }

    private void disconnectInternal(boolean reportStatus) {
        stopScan();
        mainHandler.removeCallbacks(opTimeoutRunnable);
        opQueue.clear();
        gattBusy = false;
        sessionReadQueued = false;
        connected = false;
        session = null;
        cmdChar = null;
        sessionChar = null;
        lastProtocolVersion = null;
        refreshedCacheOnce = false;

        if (gatt != null) {
            try {
                gatt.disconnect();
                gatt.close();
            } catch (Exception ignored) {
            }
            gatt = null;
        }
        if (reportStatus) {
            notifyStatus("Offline", false);
        }
    }

    public void startScan() {
        if (bluetoothAdapter == null) {
            notifyStatus("No BT", false);
            return;
        }
        if (!bluetoothAdapter.isEnabled()) {
            requestBluetoothEnable(false, true);
            return;
        }
        stopScan();
        scanner = bluetoothAdapter.getBluetoothLeScanner();
        if (scanner == null) {
            notifyStatus("No BLE", false);
            return;
        }
        scanning = true;
        notifyStatus("Scanning...", false);

        // Scan without hardware filter so ESP32 devices advertising UUID only in scan response are caught too.
        ScanSettings settings = new ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                .build();
        List<ScanFilter> filters = new ArrayList<ScanFilter>();
        scanner.startScan(filters, settings, scanCallback);
        mainHandler.postDelayed(stopScanRunnable, SCAN_TIMEOUT_MS);
    }

    public void stopScan() {
        mainHandler.removeCallbacks(stopScanRunnable);
        if (scanning && scanner != null && bluetoothAdapter != null && bluetoothAdapter.isEnabled()) {
            try {
                scanner.stopScan(scanCallback);
            } catch (Exception ignored) {
            }
        }
        scanning = false;
    }

    private void connectToDevice(BluetoothDevice device) {
        stopScan();
        notifyStatus("Connecting...", false);
        // autoConnect=false gives fast initial connection on Android 5.1
        gatt = device.connectGatt(appContext, false, gattCallback);
    }

    public void sendCommand(final byte command) {
        sendCommand(command, null);
    }

    public void sendCommand(final byte command, final byte[] additionalData) {
        if (!connected || gatt == null || cmdChar == null) {
            notifyStatus("Offline", false);
            return;
        }
        if (sharedSecret == null) {
            notifyStatus("Set pwd (12+)", true);
            return;
        }
        if (session == null && !sessionReadQueued && sessionChar != null) {
            enqueueSessionRead();
        }
        enqueueCommand(command, additionalData);
    }

    private void enqueueSessionRead() {
        sessionReadQueued = true;
        enqueueOp(new Runnable() {
            @Override
            public void run() {
                if (gatt == null || sessionChar == null || !gatt.readCharacteristic(sessionChar)) {
                    sessionReadQueued = false;
                    finishOp();
                }
            }
        });
    }

    private void enqueueCommand(final byte command, final byte[] additionalData) {
        enqueueOp(new Runnable() {
            @Override
            public void run() {
                if (gatt == null || cmdChar == null || session == null) {
                    notifyStatus("No session", connected);
                    finishOp();
                    return;
                }
                try {
                    long counter = session.takeCounter();
                    byte[] payload = OckCrypto.buildCommandPayload(
                            session.nonce, counter, command, sharedSecret, additionalData);
                    cmdChar.setWriteType(BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT);
                    cmdChar.setValue(payload);
                    if (!gatt.writeCharacteristic(cmdChar)) {
                        notifyStatus("TX fail", connected);
                        finishOp();
                    }
                } catch (Exception e) {
                    notifyStatus("Crypto err", connected);
                    finishOp();
                }
            }
        });
    }

    private void enqueueOp(final Runnable op) {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                opQueue.add(op);
                if (!gattBusy) {
                    runNextOp();
                }
            }
        });
    }

    private void finishOp() {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                mainHandler.removeCallbacks(opTimeoutRunnable);
                gattBusy = false;
                runNextOp();
            }
        });
    }

    private void runNextOp() {
        if (gattBusy || opQueue.isEmpty()) {
            return;
        }
        Runnable next = opQueue.poll();
        if (next != null) {
            gattBusy = true;
            mainHandler.postDelayed(opTimeoutRunnable, OP_TIMEOUT_MS);
            next.run();
        }
    }

    private boolean refreshDeviceCache(BluetoothGatt targetGatt) {
        try {
            Method refresh = targetGatt.getClass().getMethod("refresh");
            Object result = refresh.invoke(targetGatt);
            return result instanceof Boolean && ((Boolean) result).booleanValue();
        } catch (Exception e) {
            return false;
        }
    }

    private void setupCharacteristics() {
        if (gatt == null) {
            return;
        }
        BluetoothGattService service = gatt.getService(OckProtocol.SERVICE_UUID);
        if (service == null) {
            notifyStatus("No ffe0", connected);
            return;
        }
        cmdChar = service.getCharacteristic(OckProtocol.CHAR_COMMAND_UUID);
        sessionChar = service.getCharacteristic(OckProtocol.CHAR_SESSION_UUID);
        if (cmdChar == null) {
            notifyStatus("No ffe1", connected);
            return;
        }
        if (sessionChar == null) {
            // Older cached GATT tables on Android 5.1 can hide newly-added ffe2
            if (!refreshedCacheOnce && refreshDeviceCache(gatt)) {
                refreshedCacheOnce = true;
                enqueueOp(new Runnable() {
                    @Override
                    public void run() {
                        if (gatt == null || !gatt.discoverServices()) {
                            finishOp();
                        }
                    }
                });
                return;
            }
            notifyStatus("Old ESP FW", connected);
            return;
        }

        // Step 1: enable notifications on ffe1 via CCCD (0x2902)
        gatt.setCharacteristicNotification(cmdChar, true);
        final BluetoothGattDescriptor cccd = cmdChar.getDescriptor(OckProtocol.DESCRIPTOR_CCCD_UUID);
        if (cccd != null) {
            enqueueOp(new Runnable() {
                @Override
                public void run() {
                    cccd.setValue(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE);
                    if (gatt == null || !gatt.writeDescriptor(cccd)) {
                        finishOp();
                    }
                }
            });
        }

        // Step 2: read session info (16B nonce + 4B uint32 LE counter) from ffe2
        enqueueSessionRead();

        // Step 3: handshake sequence (same as Flutter BleBackgroundService)
        enqueueCommand(OckProtocol.CMD_GET_VERSION, null);
        enqueueCommand(OckProtocol.CMD_GET_FEATURES, null);
        enqueueCommand(OckProtocol.CMD_GET_DATA, null);
    }

    private void handleNotification(byte[] raw) {
        final OckProtocol.Response resp = OckProtocol.Response.parse(raw);
        if (resp == null) {
            return;
        }
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                switch (resp.code) {
                    case OckProtocol.RESP_INVALID_HMAC:
                        // Re-read nonce and counter before the next command
                        session = null;
                        notifyStatus("Bad HMAC", connected);
                        listener.onAuthFailed();
                        break;
                    case OckProtocol.RESP_VERSION:
                        lastProtocolVersion = resp.getString();
                        if (lastProtocolVersion != null) {
                            listener.onProtocolVersion(lastProtocolVersion);
                            if (!OckProtocol.PROTOCOL_VERSION.equals(lastProtocolVersion)) {
                                notifyStatus("FW " + lastProtocolVersion + " != V5", connected);
                            }
                        }
                        break;
                    case OckProtocol.RESP_FEATURES:
                        listener.onFeaturesReceived(resp.getUint32AsInt());
                        break;
                    case OckProtocol.RESP_LOCKED:
                    case OckProtocol.RESP_PROXIMITY_LOCKED:
                        notifyStatus("Locked", connected);
                        listener.onDoorStateChanged(true);
                        break;
                    case OckProtocol.RESP_UNLOCKED:
                    case OckProtocol.RESP_PROXIMITY_UNLOCKED:
                        notifyStatus("Unlocked", connected);
                        listener.onDoorStateChanged(false);
                        break;
                    default:
                        break;
                }
            }
        });
    }

    private void notifyStatus(final String status, final boolean isConnected) {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                listener.onStatusChanged(status, isConnected);
            }
        });
    }

    private final ScanCallback scanCallback = new ScanCallback() {
        @Override
        public void onScanResult(int callbackType, ScanResult result) {
            if (!scanning || result == null || result.getDevice() == null) {
                return;
            }
            final BluetoothDevice device = result.getDevice();
            String name = device.getName();
            boolean matchesService = false;
            if (result.getScanRecord() != null) {
                if (name == null) {
                    name = result.getScanRecord().getDeviceName();
                }
                List<ParcelUuid> uuids = result.getScanRecord().getServiceUuids();
                if (uuids != null) {
                    for (int i = 0; i < uuids.size(); i++) {
                        if (OckProtocol.SERVICE_UUID.equals(uuids.get(i).getUuid())) {
                            matchesService = true;
                            break;
                        }
                    }
                }
            }
            boolean matchesName = OckProtocol.isScrambledOckName(name);
            if (matchesService || matchesName) {
                final String foundMac = device.getAddress();
                final String foundName = name != null ? name : foundMac;
                targetMac = foundMac;
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        listener.onDeviceFound(foundMac, foundName);
                    }
                });
                connectToDevice(device);
            }
        }

        @Override
        public void onScanFailed(int errorCode) {
            scanning = false;
            notifyStatus("Scan err " + errorCode, false);
        }
    };

    private final BluetoothGattCallback gattCallback = new BluetoothGattCallback() {
        @Override
        public void onConnectionStateChange(final BluetoothGatt g, int status, int newState) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                connected = true;
                session = null;
                notifyStatus("MTU...", true);
                // Delay slightly so Android 5.1 finishes connection setup before MTU request
                mainHandler.postDelayed(new Runnable() {
                    @Override
                    public void run() {
                        if (gatt != g || !connected) {
                            return;
                        }
                        enqueueOp(new Runnable() {
                            @Override
                            public void run() {
                                if (gatt == null || !gatt.requestMtu(OckProtocol.BLE_MTU_SIZE)) {
                                    // Fallback straight to service discovery if MTU request unsupported
                                    finishOp();
                                    enqueueOp(new Runnable() {
                                        @Override
                                        public void run() {
                                            if (gatt == null || !gatt.discoverServices()) {
                                                finishOp();
                                            }
                                        }
                                    });
                                }
                            }
                        });
                    }
                }, 400L);
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        disconnectInternal(true);
                    }
                });
            }
        }

        @Override
        public void onMtuChanged(BluetoothGatt g, int mtu, int status) {
            finishOp();
            enqueueOp(new Runnable() {
                @Override
                public void run() {
                    notifyStatus("Services...", true);
                    if (gatt == null || !gatt.discoverServices()) {
                        finishOp();
                    }
                }
            });
        }

        @Override
        public void onServicesDiscovered(BluetoothGatt g, int status) {
            finishOp();
            if (status == BluetoothGatt.GATT_SUCCESS) {
                setupCharacteristics();
            } else {
                notifyStatus("Disc err " + status, connected);
            }
        }

        @Override
        public void onDescriptorWrite(BluetoothGatt g, BluetoothGattDescriptor descriptor, int status) {
            finishOp();
        }

        @Override
        public void onCharacteristicRead(BluetoothGatt g, BluetoothGattCharacteristic c, int status) {
            sessionReadQueued = false;
            if (status == BluetoothGatt.GATT_SUCCESS && OckProtocol.CHAR_SESSION_UUID.equals(c.getUuid())) {
                try {
                    session = OckCrypto.parseSessionInfo(c.getValue());
                    notifyStatus("Ready", connected);
                } catch (IllegalArgumentException e) {
                    session = null;
                    notifyStatus("Bad nonce", connected);
                }
            } else {
                notifyStatus("Read err " + status, connected);
            }
            finishOp();
        }

        @Override
        public void onCharacteristicWrite(BluetoothGatt g, BluetoothGattCharacteristic c, int status) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                notifyStatus("TX err " + status, connected);
            }
            finishOp();
        }

        @Override
        public void onCharacteristicChanged(BluetoothGatt g, BluetoothGattCharacteristic c) {
            if (OckProtocol.CHAR_COMMAND_UUID.equals(c.getUuid())) {
                handleNotification(c.getValue());
            }
        }
    };
}
