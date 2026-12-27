package org.openhab.binding.zwave.internal.protocol.security.crypto;

import java.io.Serial;

public class ZWaveCryptoRuntimeException extends RuntimeException {
    @Serial
    private static final long serialVersionUID = 2567941786693226712L;

    public ZWaveCryptoRuntimeException(String message, Throwable t) {
        super(message, t);
    }

    public ZWaveCryptoRuntimeException(String message) {
        this(message, null);
    }
}
