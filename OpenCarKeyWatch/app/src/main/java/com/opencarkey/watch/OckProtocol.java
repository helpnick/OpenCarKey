package com.opencarkey.watch;

import java.util.UUID;

/**
 * OpenCarKey V5 BLE protocol constants and helpers.
 * Mirrors Firmware/LockController/lib/OckCore/src/OckProtocol.h and bluetooth.cpp.
 */
public final class OckProtocol {

    public static final String PROTOCOL_VERSION = "V5";

    // Target device defaults
    public static final String DEFAULT_DEVICE_NAME = "Door";
    public static final String DEFAULT_MAC = "58:2A:BD:60:A3:3A";

    // BLE GATT UUIDs
    public static final UUID SERVICE_UUID =
            UUID.fromString("0000ffe0-0000-1000-8000-00805f9b34fb");
    public static final UUID CHAR_COMMAND_UUID =
            UUID.fromString("0000ffe1-0000-1000-8000-00805f9b34fb");
    public static final UUID CHAR_SESSION_UUID =
            UUID.fromString("0000ffe2-0000-1000-8000-00805f9b34fb");
    public static final UUID DESCRIPTOR_CCCD_UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb");

    // MTU requested on connect (command payload is 33..46 bytes, > default 20-byte ATT payload)
    public static final int BLE_MTU_SIZE = 64;

    // Sizes and limits
    public static final int HMAC_SIZE = 32;
    public static final int SESSION_NONCE_SIZE = 16;
    public static final int SESSION_INFO_SIZE = SESSION_NONCE_SIZE + 4; // 20 bytes
    public static final int MAX_DATA_LENGTH = 12;
    public static final int MIN_MESSAGE_SIZE = HMAC_SIZE + 1; // 33 bytes
    public static final int MAX_HMAC_INPUT_SIZE = SESSION_NONCE_SIZE + 4 + 1 + 1 + MAX_DATA_LENGTH;
    public static final int MIN_PASSWORD_LENGTH = 12;
    public static final long MAX_COUNTER = 0xFFFFFFFFL;
    public static final long ROLLING_WINDOW = 64L;

    // Client -> ESP32 commands (written to ffe1)
    public static final byte CMD_GET_VERSION        = 0x00;
    public static final byte CMD_GET_DATA           = 0x01;
    public static final byte CMD_LOCK_DOORS         = 0x02;
    public static final byte CMD_UNLOCK_DOORS       = 0x03;
    public static final byte CMD_OPEN_TRUNK         = 0x04;
    public static final byte CMD_START_ENGINE       = 0x05;
    public static final byte CMD_STOP_ENGINE        = 0x06;
    public static final byte CMD_PROXIMITY_KEY_ON   = 0x07;
    public static final byte CMD_PROXIMITY_KEY_OFF  = 0x08;
    public static final byte CMD_PROXIMITY_COOLDOWN = 0x09; // 4B float32 LE (minutes)
    public static final byte CMD_RSSI_TRIGGER       = 0x0A; // 8B: 2x float32 LE (trigger, deadZone)
    public static final byte CMD_GET_RSSI           = 0x0B;
    public static final byte CMD_GET_FEATURES       = 0x0C;
    public static final byte CMD_OPEN_WINDOWS       = 0x0D;
    public static final byte CMD_CLOSE_WINDOWS      = 0x0E;

    // ESP32 -> Client notifications (from ffe1)
    public static final byte RESP_INVALID_HMAC       = 0x00;
    public static final byte RESP_VERSION            = 0x01; // UTF-8 string
    public static final byte RESP_LOCKED             = 0x02;
    public static final byte RESP_PROXIMITY_LOCKED   = 0x03;
    public static final byte RESP_UNLOCKED           = 0x04;
    public static final byte RESP_PROXIMITY_UNLOCKED = 0x05;
    public static final byte RESP_RSSI               = 0x06; // 4B float32 LE
    public static final byte RESP_FEATURES           = 0x07; // 4B uint32 LE bitmask
    public static final byte RESP_ENGINE_STARTED     = 0x08;
    public static final byte RESP_ENGINE_STOPPED     = 0x09;
    public static final byte RESP_WINDOWS_OPENED     = 0x0A;
    public static final byte RESP_WINDOWS_CLOSED     = 0x0B;

    // Feature bitmask flags
    public static final int FEATURE_DOORS_LOCK = 1 << 0;
    public static final int FEATURE_TRUNK_OPEN = 1 << 1;
    public static final int FEATURE_ENGINE     = 1 << 2;
    public static final int FEATURE_WINDOWS    = 1 << 3;

    // "OCK_" XOR 0x5A in uppercase hex: 'O'^0x5A=0x15, 'C'^0x5A=0x19, 'K'^0x5A=0x11, '_'^0x5A=0x05
    private static final String SCRAMBLED_PREFIX_HEX = "15191105";
    private static final int SCRAMBLE_KEY = 0x5A;

    private OckProtocol() {
    }

    /**
     * Checks whether an advertised BLE device name matches the ESP32 scrambleName("...") format.
     */
    public static boolean isScrambledOckName(String advertisedName) {
        if (advertisedName == null || advertisedName.length() < SCRAMBLED_PREFIX_HEX.length()) {
            return false;
        }
        return advertisedName.toUpperCase().startsWith(SCRAMBLED_PREFIX_HEX);
    }

    /**
     * Encodes "OCK_" + name by XORing every byte with 0x5A into uppercase hex, matching ESP32 firmware.
     */
    public static String scrambleName(String name) {
        try {
            byte[] input = ("OCK_" + name).getBytes("UTF-8");
            char[] hex = new char[input.length * 2];
            final char[] digits = "0123456789ABCDEF".toCharArray();
            for (int i = 0; i < input.length; i++) {
                int x = (input[i] & 0xFF) ^ SCRAMBLE_KEY;
                hex[i * 2] = digits[(x >>> 4) & 0x0F];
                hex[i * 2 + 1] = digits[x & 0x0F];
            }
            return new String(hex);
        } catch (Exception e) {
            return "";
        }
    }

    public static long readUint32LE(byte[] buf, int offset) {
        return (buf[offset] & 0xFFL)
                | ((buf[offset + 1] & 0xFFL) << 8)
                | ((buf[offset + 2] & 0xFFL) << 16)
                | ((buf[offset + 3] & 0xFFL) << 24);
    }

    public static void writeUint32LE(long value, byte[] out, int offset) {
        out[offset]     = (byte) (value & 0xFFL);
        out[offset + 1] = (byte) ((value >>> 8) & 0xFFL);
        out[offset + 2] = (byte) ((value >>> 16) & 0xFFL);
        out[offset + 3] = (byte) ((value >>> 24) & 0xFFL);
    }

    public static String bytesToHex(byte[] bytes) {
        if (bytes == null) {
            return "";
        }
        final char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = digits[v >>> 4];
            out[i * 2 + 1] = digits[v & 0x0F];
        }
        return new String(out);
    }

    /**
     * Parses an ESP32 notification frame: [code] or [code][dataLen][data...].
     */
    public static final class Response {
        public final byte code;
        public final byte[] data;

        public Response(byte code, byte[] data) {
            this.code = code;
            this.data = data;
        }

        public static Response parse(byte[] raw) {
            if (raw == null || raw.length == 0) {
                return null;
            }
            byte code = raw[0];
            if (raw.length == 1) {
                return new Response(code, null);
            }
            int dataLen = raw[1] & 0xFF;
            if (raw.length < 2 + dataLen) {
                return null;
            }
            byte[] data = new byte[dataLen];
            System.arraycopy(raw, 2, data, 0, dataLen);
            return new Response(code, data);
        }

        public String getString() {
            if (data == null) {
                return null;
            }
            try {
                return new String(data, "UTF-8");
            } catch (Exception e) {
                return null;
            }
        }

        public int getUint32AsInt() {
            if (data == null || data.length != 4) {
                return 0;
            }
            return (int) readUint32LE(data, 0);
        }
    }
}
