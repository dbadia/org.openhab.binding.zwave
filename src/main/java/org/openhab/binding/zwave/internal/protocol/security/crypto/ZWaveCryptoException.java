package org.openhab.binding.zwave.internal.protocol.security.crypto;

import java.io.Serial;

public class ZWaveCryptoException extends Exception {
    @Serial
    private static final long serialVersionUID = -2686760569555847212L;

    public ZWaveCryptoException(String message, Throwable t) {
        super(message, t);
    }

    public ZWaveCryptoException(String message) {
        this(message, null);
    }
}
