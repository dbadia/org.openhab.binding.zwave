/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.binding.zwave.internal.protocol.security;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Coordinates interactive Z-Wave S2 authentication prompts between {@code ZWaveNodeInitStageAdvancer} and the binding's
 * HTTP servlet ({@code /zwave/s2}).
 * <p>
 * Two prompt phases match the Z-Wave S2 bootstrapping specification (SDS13783-4 §3.6.6):
 * <ol>
 * <li><b>Step 4b ({@link State#AWAITING_KEY_CHOICE})</b> — after {@code KEX_REPORT} and before {@code KEX_SET}: the
 * user chooses to scan the QR code, proceed to enter the 5-digit PIN, pair without authentication (only when allowed
 * for non-access-control devices requesting {@code S2_UNAUTHENTICATED}), or cancel.</li>
 * <li><b>Step 8 ({@link State#AWAITING_PIN})</b> — after {@code PUBLIC_KEY_REPORT}: the device's partial DSK
 * (bytes 3..16) is displayed for visual verification and the user enters the 5-digit PIN (or scans/pastes the QR code
 * / full DSK).</li>
 * </ol>
 */
@Component(service = ZWaveS2AuthCoordinator.class)
public class ZWaveS2AuthCoordinator {
    private static final Logger logger = LoggerFactory.getLogger(ZWaveS2AuthCoordinator.class);

    /** S2 spec TAI1 / TAI2 user interaction timeout (240 seconds). */
    public static final long DEFAULT_PROMPT_TIMEOUT_MILLIS = TimeUnit.SECONDS.toMillis(240);

    private static volatile ZWaveS2AuthCoordinator activeInstance;

    public enum State {
        IDLE,
        AWAITING_KEY_CHOICE,
        AWAITING_PIN,
        IN_PROGRESS,
        COMPLETED,
        FAILED,
        CANCELLED
    }

    public enum KeyChoiceAction {
        AUTHENTICATE_WITH_DSK,
        AUTHENTICATE_WITH_PIN,
        PAIR_UNAUTHENTICATED,
        CANCEL
    }

    public static class KeyChoiceResult {
        private final KeyChoiceAction action;
        private final ZWaveS2DskFile.Entry dskEntry;

        public KeyChoiceResult(KeyChoiceAction action, ZWaveS2DskFile.Entry dskEntry) {
            this.action = action;
            this.dskEntry = dskEntry;
        }

        public KeyChoiceAction getAction() {
            return action;
        }

        public ZWaveS2DskFile.Entry getDskEntry() {
            return dskEntry;
        }
    }

    public static class StatusSnapshot {
        private final State state;
        private final String sessionId;
        private final int nodeId;
        private final List<String> requestedKeys;
        private final boolean allowUnauthenticated;
        private final String partialDsk;
        private final long remainingSeconds;
        private final String message;

        public StatusSnapshot(State state, String sessionId, int nodeId, List<String> requestedKeys,
                boolean allowUnauthenticated, String partialDsk, long remainingSeconds, String message) {
            this.state = state;
            this.sessionId = sessionId;
            this.nodeId = nodeId;
            this.requestedKeys = requestedKeys;
            this.allowUnauthenticated = allowUnauthenticated;
            this.partialDsk = partialDsk;
            this.remainingSeconds = remainingSeconds;
            this.message = message;
        }

        public State getState() {
            return state;
        }

        public String getSessionId() {
            return sessionId;
        }

        public int getNodeId() {
            return nodeId;
        }

        public List<String> getRequestedKeys() {
            return requestedKeys;
        }

        public boolean isAllowUnauthenticated() {
            return allowUnauthenticated;
        }

        public String getPartialDsk() {
            return partialDsk;
        }

        public long getRemainingSeconds() {
            return remainingSeconds;
        }

        public String getMessage() {
            return message;
        }
    }

    public static class SubmissionResult {
        private final boolean ok;
        private final int statusCode;
        private final String error;
        private final String message;

        private SubmissionResult(boolean ok, int statusCode, String error, String message) {
            this.ok = ok;
            this.statusCode = statusCode;
            this.error = error;
            this.message = message;
        }

        public static SubmissionResult success(String message) {
            return new SubmissionResult(true, 200, null, message);
        }

        public static SubmissionResult error(int statusCode, String error) {
            return new SubmissionResult(false, statusCode, error, null);
        }

        public boolean isOk() {
            return ok;
        }

        public int getStatusCode() {
            return statusCode;
        }

        public String getError() {
            return error;
        }

        public String getMessage() {
            return message;
        }
    }

    private final Object lock = new Object();
    private final long promptTimeoutMillis;

    private State state = State.IDLE;
    private String sessionId;
    private int nodeId;
    private List<String> requestedKeys = Collections.emptyList();
    private boolean allowUnauthenticated;
    private String partialDsk;
    private byte[] expectedPublicKey;
    private long expiresAtMillis;
    private String message = "";

    private CompletableFuture<KeyChoiceResult> pendingKeyChoice;
    private CompletableFuture<ZWaveS2DskFile.Entry> pendingPin;

    public ZWaveS2AuthCoordinator() {
        this(DEFAULT_PROMPT_TIMEOUT_MILLIS);
    }

    public ZWaveS2AuthCoordinator(long promptTimeoutMillis) {
        this.promptTimeoutMillis = promptTimeoutMillis;
    }

    @Activate
    protected void activate() {
        activeInstance = this;
        logger.debug("ZWaveS2AuthCoordinator activated");
    }

    @Deactivate
    protected void deactivate() {
        if (activeInstance == this) {
            activeInstance = null;
        }
        cancelPending("Binding stopped");
        logger.debug("ZWaveS2AuthCoordinator deactivated");
    }

    public static ZWaveS2AuthCoordinator getActiveInstance() {
        return activeInstance;
    }

    /**
     * Determines whether "Pair without authentication" is permitted by the S2 spec for a node's requested keys.
     * Access-control devices (e.g. door locks) request {@link ZWaveKeyType#S2_ACCESS_CONTROL} and must not be
     * downgraded to unauthenticated.
     */
    public static boolean isUnauthenticatedAllowed(List<ZWaveKeyType> requestedKeys) {
        if (requestedKeys == null || requestedKeys.isEmpty()) {
            return false;
        }
        boolean requestsUnauth = requestedKeys.contains(ZWaveKeyType.S2_UNAUTHENTICATED);
        boolean requestsAccessControl = requestedKeys.contains(ZWaveKeyType.S2_ACCESS_CONTROL);
        return requestsUnauth && (requestsAccessControl == false);
    }

    /**
     * Step 4b: Prompts the user to choose QR code, 5-digit PIN, pair without authentication (if allowed), or cancel.
     *
     * @return the user's choice, or {@code null} if the prompt timed out
     */
    public KeyChoiceResult awaitKeyChoice(int nodeId, List<ZWaveKeyType> requestedKeyTypes,
            boolean allowUnauthenticated) {
        CompletableFuture<KeyChoiceResult> future = new CompletableFuture<>();
        List<String> keyNames = new ArrayList<>();
        for (ZWaveKeyType keyType : requestedKeyTypes) {
            keyNames.add(keyType.name());
        }
        String newSessionId = UUID.randomUUID().toString();
        long deadline = System.currentTimeMillis() + promptTimeoutMillis;

        synchronized (lock) {
            cancelPendingLocked("Superseded by new S2 inclusion for node " + nodeId);
            this.state = State.AWAITING_KEY_CHOICE;
            this.sessionId = newSessionId;
            this.nodeId = nodeId;
            this.requestedKeys = Collections.unmodifiableList(keyNames);
            this.allowUnauthenticated = allowUnauthenticated;
            this.partialDsk = null;
            this.expectedPublicKey = null;
            this.expiresAtMillis = deadline;
            this.message = "Node " + nodeId + " requested S2 authentication. Choose how to proceed.";
            this.pendingKeyChoice = future;
            this.pendingPin = null;
        }

        logger.info("NODE {}: SECURITY_2_INC awaiting S2 authentication choice at /zwave/s2 (allowUnauthenticated={})",
                nodeId, allowUnauthenticated);

        try {
            return future.get(promptTimeoutMillis, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            synchronized (lock) {
                if (this.pendingKeyChoice == future) {
                    this.pendingKeyChoice = null;
                    this.state = State.FAILED;
                    this.message = "Node " + nodeId + ": timed out waiting for S2 authentication choice.";
                }
            }
            logger.warn("NODE {}: SECURITY_2_INC timed out waiting for S2 authentication choice", nodeId);
            return null;
        } catch (CancellationException e) {
            return new KeyChoiceResult(KeyChoiceAction.CANCEL, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            synchronized (lock) {
                if (this.pendingKeyChoice == future) {
                    this.pendingKeyChoice = null;
                    this.state = State.CANCELLED;
                    this.message = "Node " + nodeId + ": S2 inclusion interrupted.";
                }
            }
            return new KeyChoiceResult(KeyChoiceAction.CANCEL, null);
        } catch (ExecutionException e) {
            logger.error("NODE {}: SECURITY_2_INC error waiting for S2 authentication choice", nodeId, e);
            return new KeyChoiceResult(KeyChoiceAction.CANCEL, null);
        }
    }

    /**
     * Step 8: Displays the device's partial DSK (bytes 3..16) and waits for the user to enter the 5-digit PIN
     * (or scan/paste the QR code or full DSK).
     *
     * @param nodeId the node being included
     * @param obfuscatedPublicKey the 32-byte public key received in {@code PUBLIC_KEY_REPORT}
     * @return the validated {@link ZWaveS2DskFile.Entry}, or {@code null} if cancelled or timed out
     */
    public ZWaveS2DskFile.Entry awaitPinOrDsk(int nodeId, byte[] obfuscatedPublicKey) {
        CompletableFuture<ZWaveS2DskFile.Entry> future = new CompletableFuture<>();
        String formattedPartial = ZWaveS2DskFile.formatDsk(obfuscatedPublicKey, true);
        String newSessionId = UUID.randomUUID().toString();
        long deadline = System.currentTimeMillis() + promptTimeoutMillis;

        synchronized (lock) {
            cancelPendingLocked("Superseded by Step 8 PIN verification for node " + nodeId);
            this.state = State.AWAITING_PIN;
            this.sessionId = newSessionId;
            this.nodeId = nodeId;
            this.allowUnauthenticated = false;
            this.partialDsk = formattedPartial;
            this.expectedPublicKey = obfuscatedPublicKey.clone();
            this.expiresAtMillis = deadline;
            this.message = "Node " + nodeId + ": verify the DSK below matches the device label and enter the 5-digit PIN.";
            this.pendingKeyChoice = null;
            this.pendingPin = future;
        }

        logger.info("NODE {}: SECURITY_2_INC awaiting 5-digit PIN or QR code at /zwave/s2 for partial DSK {}", nodeId,
                formattedPartial);

        try {
            return future.get(promptTimeoutMillis, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            synchronized (lock) {
                if (this.pendingPin == future) {
                    this.pendingPin = null;
                    this.expectedPublicKey = null;
                    this.state = State.FAILED;
                    this.message = "Node " + nodeId + ": timed out waiting for 5-digit PIN.";
                }
            }
            logger.warn("NODE {}: SECURITY_2_INC timed out waiting for 5-digit PIN", nodeId);
            return null;
        } catch (CancellationException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            synchronized (lock) {
                if (this.pendingPin == future) {
                    this.pendingPin = null;
                    this.expectedPublicKey = null;
                    this.state = State.CANCELLED;
                    this.message = "Node " + nodeId + ": S2 inclusion interrupted.";
                }
            }
            return null;
        } catch (ExecutionException e) {
            logger.error("NODE {}: SECURITY_2_INC error waiting for 5-digit PIN", nodeId, e);
            return null;
        }
    }

    public void notifyInProgress(int nodeId, String statusMessage) {
        synchronized (lock) {
            if (this.nodeId == nodeId && this.pendingKeyChoice == null && this.pendingPin == null) {
                this.state = State.IN_PROGRESS;
                this.message = statusMessage;
            }
        }
    }

    public void notifyCompleted(int nodeId, String statusMessage) {
        synchronized (lock) {
            if (this.nodeId == nodeId || this.state == State.IN_PROGRESS) {
                this.pendingKeyChoice = null;
                this.pendingPin = null;
                this.expectedPublicKey = null;
                this.state = State.COMPLETED;
                this.message = statusMessage;
            }
        }
    }

    public void notifyFailed(int nodeId, String statusMessage) {
        synchronized (lock) {
            if (this.nodeId == nodeId) {
                this.pendingKeyChoice = null;
                this.pendingPin = null;
                this.expectedPublicKey = null;
                if (this.state != State.CANCELLED) {
                    this.state = State.FAILED;
                    this.message = statusMessage;
                }
            }
        }
    }

    public StatusSnapshot getStatus() {
        synchronized (lock) {
            long remaining = 0;
            if (state == State.AWAITING_KEY_CHOICE || state == State.AWAITING_PIN) {
                remaining = Math.max(0, TimeUnit.MILLISECONDS.toSeconds(expiresAtMillis - System.currentTimeMillis()));
            }
            return new StatusSnapshot(state, sessionId, nodeId, requestedKeys, allowUnauthenticated, partialDsk,
                    remaining, message);
        }
    }

    /**
     * Handles a user submission from the HTTP servlet.
     */
    public SubmissionResult submit(String submittedSessionId, String action, String input) {
        if (action == null || action.isBlank()) {
            return SubmissionResult.error(400, "Missing action");
        }
        String normalizedAction = action.strip().toLowerCase(Locale.ROOT);
        String trimmedInput = input == null ? "" : input.strip();

        synchronized (lock) {
            if (state != State.AWAITING_KEY_CHOICE && state != State.AWAITING_PIN) {
                return SubmissionResult.error(409, "No S2 inclusion is currently waiting for input.");
            }
            if (submittedSessionId == null || submittedSessionId.equals(this.sessionId) == false) {
                return SubmissionResult.error(409, "Session ID does not match the active S2 inclusion prompt.");
            }

            if ("cancel".equals(normalizedAction)) {
                CompletableFuture<KeyChoiceResult> keyFuture = this.pendingKeyChoice;
                CompletableFuture<ZWaveS2DskFile.Entry> pinFuture = this.pendingPin;
                this.pendingKeyChoice = null;
                this.pendingPin = null;
                this.expectedPublicKey = null;
                this.state = State.CANCELLED;
                this.message = "Node " + nodeId + ": S2 inclusion cancelled by user.";
                if (keyFuture != null) {
                    keyFuture.complete(new KeyChoiceResult(KeyChoiceAction.CANCEL, null));
                }
                if (pinFuture != null) {
                    pinFuture.cancel(false);
                }
                return SubmissionResult.success("S2 inclusion cancelled.");
            }

            if (state == State.AWAITING_KEY_CHOICE) {
                return handleKeyChoiceSubmitLocked(normalizedAction, trimmedInput);
            } else {
                return handlePinSubmitLocked(normalizedAction, trimmedInput);
            }
        }
    }

    private SubmissionResult handleKeyChoiceSubmitLocked(String action, String input) {
        CompletableFuture<KeyChoiceResult> future = this.pendingKeyChoice;
        if (future == null) {
            return SubmissionResult.error(409, "No key choice prompt is active.");
        }

        if ("unauthenticated".equals(action)) {
            if (this.allowUnauthenticated == false) {
                return SubmissionResult.error(400,
                        "Pairing without authentication is not allowed for this device (requires S2 Access Control or does not support S2 Unauthenticated).");
            }
            this.pendingKeyChoice = null;
            this.state = State.IN_PROGRESS;
            this.message = "Node " + nodeId + ": pairing without authentication (S2 Unauthenticated)...";
            future.complete(new KeyChoiceResult(KeyChoiceAction.PAIR_UNAUTHENTICATED, null));
            return SubmissionResult.success("Continuing with S2 Unauthenticated.");
        }

        if ("qr".equals(action)) {
            if (input.isEmpty()) {
                return SubmissionResult.error(400, "Please scan or paste the device QR code (or full 40-digit DSK).");
            }
            ZWaveS2DskFile.Entry entry = ZWaveS2DskFile.parseEntry(input);
            if (entry == null || entry.isPinOnly()) {
                return SubmissionResult.error(400,
                        "Invalid QR code or full DSK. Expected a Z-Wave S2 QR string (starting with 90) or 40-digit DSK.");
            }
            this.pendingKeyChoice = null;
            this.state = State.IN_PROGRESS;
            this.message = "Node " + nodeId + ": verifying scanned QR code / DSK...";
            future.complete(new KeyChoiceResult(KeyChoiceAction.AUTHENTICATE_WITH_DSK, entry));
            return SubmissionResult.success("QR code accepted. Continuing S2 inclusion...");
        }

        if ("pin".equals(action)) {
            ZWaveS2DskFile.Entry preEnteredPin = null;
            if (input.isEmpty() == false) {
                preEnteredPin = ZWaveS2DskFile.parseEntry(input);
                if (preEnteredPin == null || preEnteredPin.isPinOnly() == false) {
                    return SubmissionResult.error(400,
                            "Invalid 5-digit PIN. Expected 5 digits between 00000 and 65535.");
                }
            }
            this.pendingKeyChoice = null;
            this.state = State.IN_PROGRESS;
            this.message = "Node " + nodeId + ": requesting device public key for PIN verification...";
            future.complete(new KeyChoiceResult(KeyChoiceAction.AUTHENTICATE_WITH_PIN, preEnteredPin));
            return SubmissionResult.success("Proceeding to PIN verification...");
        }

        return SubmissionResult.error(400, "Unsupported action: " + action);
    }

    private SubmissionResult handlePinSubmitLocked(String action, String input) {
        CompletableFuture<ZWaveS2DskFile.Entry> future = this.pendingPin;
        if (future == null) {
            return SubmissionResult.error(409, "No PIN verification prompt is active.");
        }

        if ("pin".equals(action) == false && "qr".equals(action) == false) {
            return SubmissionResult.error(400, "Unsupported action during PIN verification: " + action);
        }
        if (input.isEmpty()) {
            return SubmissionResult.error(400, "Please enter the 5-digit PIN or scan/paste the QR code.");
        }

        ZWaveS2DskFile.Entry entry = ZWaveS2DskFile.parseEntry(input);
        if (entry == null) {
            return SubmissionResult.error(400,
                    "Invalid input. Expected a 5-digit PIN (00000-65535), full 40-digit DSK, or Z-Wave S2 QR code.");
        }
        if ("qr".equals(action) && entry.isPinOnly()) {
            return SubmissionResult.error(400,
                    "Invalid QR code or full DSK. Expected a Z-Wave S2 QR string (starting with 90) or 40-digit DSK.");
        }

        // If a full DSK / QR was provided, verify bytes 3..16 match the node's public key right away so the user can
        // retry on mismatch without aborting inclusion.
        if (entry.isPinOnly() == false && this.expectedPublicKey != null) {
            byte[] dskBytes = entry.getDskBytes();
            if (Arrays.equals(dskBytes, 2, 16, this.expectedPublicKey, 2, 16) == false) {
                return SubmissionResult.error(400,
                        "The scanned QR code / DSK does not match this device's partial DSK (" + this.partialDsk
                                + "). Please check the device and try again.");
            }
        }

        this.pendingPin = null;
        this.expectedPublicKey = null;
        this.state = State.IN_PROGRESS;
        this.message = "Node " + nodeId + ": PIN/DSK submitted, completing S2 key exchange...";
        future.complete(entry);
        return SubmissionResult.success("PIN/DSK accepted. Completing S2 inclusion...");
    }

    private void cancelPending(String reason) {
        synchronized (lock) {
            cancelPendingLocked(reason);
        }
    }

    private void cancelPendingLocked(String reason) {
        if (this.pendingKeyChoice != null) {
            this.pendingKeyChoice.cancel(false);
            this.pendingKeyChoice = null;
        }
        if (this.pendingPin != null) {
            this.pendingPin.cancel(false);
            this.pendingPin = null;
        }
        this.expectedPublicKey = null;
        if (this.state == State.AWAITING_KEY_CHOICE || this.state == State.AWAITING_PIN) {
            this.state = State.CANCELLED;
            this.message = reason;
        }
    }
}
