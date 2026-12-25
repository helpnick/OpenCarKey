package com.opencarkey.watch;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure Java (JCA) implementation of OpenCarKey V5 rolling-code cryptography.
 * Uses only java.security.MessageDigest (SHA-256) and javax.crypto.Mac (HmacSHA256).
 * Compatible with Android 5.1 (API 22) MIPS and Java 7.
 */
public final class OckCrypto {

    private OckCrypto() {
    }

    /**
     * Session state read from characteristic ffe2 on every connection:
     * 16-byte random nonce + 4-byte uint32 little-endian rolling counter.
     */
    public static final class Session {
        public final byte[] nonce;
        private long nextCounter;

        public Session(byte[] nonce, long nextCounter) {
            this.nonce = nonce;
            this.nextCounter = nextCounter;
        }

        public synchronized long takeCounter() {
            if (nextCounter < 0L || nextCounter > OckProtocol.MAX_COUNTER) {
                throw new IllegalStateException("Counter exhausted");
            }
            return nextCounter++;
        }

        public synchronized long peekCounter() {
            return nextCounter;
        }
    }

    /**
     * Derives the 32-byte shared secret: SHA-256(UTF-8(password without '\0')).
     */
    public static byte[] deriveSharedSecret(String password) throws GeneralSecurityException {
        if (password == null) {
            throw new IllegalArgumentException("Password is null");
        }
        String cleaned = password.replace("\u0000", "");
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return sha256.digest(cleaned.getBytes("UTF-8"));
        } catch (java.io.UnsupportedEncodingException e) {
            throw new GeneralSecurityException("UTF-8 unavailable", e);
        }
    }

    /**
     * Parses the 20-byte ffe2 session info: [16B nonce][4B uint32 LE counter].
     */
    public static Session parseSessionInfo(byte[] value) {
        if (value == null || value.length != OckProtocol.SESSION_INFO_SIZE) {
            int got = value == null ? 0 : value.length;
            throw new IllegalArgumentException("Session info must be 20 bytes, got " + got);
        }
        byte[] nonce = new byte[OckProtocol.SESSION_NONCE_SIZE];
        System.arraycopy(value, 0, nonce, 0, OckProtocol.SESSION_NONCE_SIZE);

        boolean allZero = true;
        for (int i = 0; i < nonce.length; i++) {
            if (nonce[i] != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            throw new IllegalArgumentException("Session info has all-zero nonce");
        }

        long counter = OckProtocol.readUint32LE(value, OckProtocol.SESSION_NONCE_SIZE);
        return new Session(nonce, counter);
    }

    /**
     * Builds the HMAC input:
     *   [16B nonce][4B counter uint32 LE][1B command]
     * or with additional data (1..12 bytes):
     *   [16B nonce][4B counter uint32 LE][1B command][1B dataLen][dataLen bytes]
     */
    public static byte[] buildHmacInput(byte[] nonce, long counter, byte command, byte[] additionalData) {
        if (nonce == null || nonce.length != OckProtocol.SESSION_NONCE_SIZE) {
            throw new IllegalArgumentException("Nonce must be 16 bytes");
        }
        if (counter < 0L || counter > OckProtocol.MAX_COUNTER) {
            throw new IllegalArgumentException("Counter out of uint32 range");
        }
        boolean hasData = additionalData != null && additionalData.length > 0;
        if (hasData && additionalData.length > OckProtocol.MAX_DATA_LENGTH) {
            throw new IllegalArgumentException("Additional data exceeds 12 bytes");
        }

        int len = OckProtocol.SESSION_NONCE_SIZE + 4 + 1 + (hasData ? 1 + additionalData.length : 0);
        byte[] input = new byte[len];
        System.arraycopy(nonce, 0, input, 0, OckProtocol.SESSION_NONCE_SIZE);
        OckProtocol.writeUint32LE(counter, input, OckProtocol.SESSION_NONCE_SIZE);
        input[OckProtocol.SESSION_NONCE_SIZE + 4] = command;
        if (hasData) {
            input[OckProtocol.SESSION_NONCE_SIZE + 5] = (byte) additionalData.length;
            System.arraycopy(additionalData, 0, input, OckProtocol.SESSION_NONCE_SIZE + 6, additionalData.length);
        }
        return input;
    }

    /**
     * Computes HMAC-SHA256(sharedSecret, message) -> 32 bytes.
     */
    public static byte[] computeHmacSha256(byte[] sharedSecret, byte[] message)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(sharedSecret, "HmacSHA256"));
        return mac.doFinal(message);
    }

    /**
     * Builds the final packet written to characteristic ffe1:
     *   [32B HMAC-SHA256][1B command] (+ [1B dataLen][data])
     */
    public static byte[] buildCommandPayload(byte[] nonce, long counter, byte command,
                                             byte[] sharedSecret, byte[] additionalData)
            throws GeneralSecurityException {
        boolean hasData = additionalData != null && additionalData.length > 0;
        byte[] hmacInput = buildHmacInput(nonce, counter, command, additionalData);
        byte[] hmac = computeHmacSha256(sharedSecret, hmacInput);

        int totalLen = OckProtocol.HMAC_SIZE + 1 + (hasData ? 1 + additionalData.length : 0);
        byte[] payload = new byte[totalLen];
        System.arraycopy(hmac, 0, payload, 0, OckProtocol.HMAC_SIZE);
        payload[OckProtocol.HMAC_SIZE] = command;
        if (hasData) {
            payload[OckProtocol.HMAC_SIZE + 1] = (byte) additionalData.length;
            System.arraycopy(additionalData, 0, payload, OckProtocol.HMAC_SIZE + 2, additionalData.length);
        }
        return payload;
    }
}
