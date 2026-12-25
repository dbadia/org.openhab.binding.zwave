/*
 * Copyright (c) 2010-2025 Contributors to the openHAB project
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
package org.openhab.binding.zwave.handler;

import static org.openhab.binding.zwave.ZWaveBindingConstants.*;
import static org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoOperations.exceptionToLog;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.Calendar;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.eclipse.jdt.annotation.NonNull;
import org.openhab.binding.zwave.ZWaveBindingConstants;
import org.openhab.binding.zwave.actions.ZWaveControllerActions;
import org.openhab.binding.zwave.internal.protocol.SerialMessage;
import org.openhab.binding.zwave.internal.protocol.ZWaveController;
import org.openhab.binding.zwave.internal.protocol.ZWaveDeviceClass.Specific;
import org.openhab.binding.zwave.internal.protocol.ZWaveEventListener;
import org.openhab.binding.zwave.internal.protocol.ZWaveIoHandler;
import org.openhab.binding.zwave.internal.protocol.ZWaveNode;
import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveSecurity0CommandClass;
import org.openhab.binding.zwave.internal.protocol.event.ZWaveEvent;
import org.openhab.binding.zwave.internal.protocol.event.ZWaveNetworkEvent;
import org.openhab.binding.zwave.internal.protocol.event.ZWaveNetworkStateEvent;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2DskFile;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveSecurityNetworkKeys;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoOperations;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoOperationsFactory;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.openhab.binding.zwave.internal.protocol.transaction.ZWaveCommandClassTransactionPayload;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.config.core.validation.ConfigValidationException;
import org.openhab.core.thing.Bridge;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.UID;
import org.openhab.core.thing.binding.BaseBridgeHandler;
import org.openhab.core.thing.binding.ThingHandlerService;
import org.openhab.core.types.Command;
import org.osgi.framework.Bundle;
import org.osgi.framework.FrameworkUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The {@link ZWaveControllerHandler} is responsible for handling commands, which are
 * sent to one of the channels.
 *
 * @author Chris Jackson - Initial contribution
 */
public abstract class ZWaveControllerHandler extends BaseBridgeHandler implements ZWaveEventListener, ZWaveIoHandler {

    private static final Logger logger = LoggerFactory.getLogger(ZWaveControllerHandler.class);

    private volatile ZWaveController controller;

    private Set<ZWaveEventListener> listeners = new HashSet<ZWaveEventListener>();

    private Boolean isMaster;
    private Integer sucNode;

    private Integer secureInclusionMode;
    private Integer healTime;
    private Integer wakeupDefaultPeriod;
    private Integer maxAwakePeriod;

    private final int SEARCHTIME_MINIMUM = 20;
    private final int SEARCHTIME_DEFAULT = 30;
    private final int SEARCHTIME_MAXIMUM = 300;
    private int searchTime;

    private ScheduledFuture<?> healJob = null;
    private ZWaveSecurityNetworkKeys networkSecurityKeys;

    public ZWaveControllerHandler(@NonNull Bridge bridge) {
        super(bridge);
    }

    @Override
    public Collection<Class<? extends ThingHandlerService>> getServices() {
        return List.of(ZWaveControllerActions.class);
    }

    @Override
    public void initialize() {
        logger.debug("Initializing ZWave Controller {}.", getThing().getUID());
        logBuildInfo();

        Object param;
        param = getConfig().get(CONFIGURATION_MASTER);
        if (param instanceof Boolean) {
            isMaster = (Boolean) param;
        } else {
            isMaster = true;
        }

        param = getConfig().get(CONFIGURATION_SECUREINCLUSION);
        if (param instanceof BigDecimal) {
            secureInclusionMode = ((BigDecimal) param).intValue();
        } else {
            secureInclusionMode = 0;
        }

        param = getConfig().get(CONFIGURATION_INCLUSIONTIMEOUT);
        if (param instanceof BigDecimal) {
            searchTime = ((BigDecimal) param).intValue();
        } else {
            searchTime = SEARCHTIME_DEFAULT;
        }

        if (searchTime < SEARCHTIME_MINIMUM || searchTime > SEARCHTIME_MAXIMUM) {
            searchTime = SEARCHTIME_DEFAULT;
        }

        param = getConfig().get(CONFIGURATION_DEFAULTWAKEUPPERIOD);
        if (param instanceof BigDecimal) {
            wakeupDefaultPeriod = ((BigDecimal) param).intValue();
        } else {
            wakeupDefaultPeriod = 0;
        }

        param = getConfig().get(CONFIGURATION_MAXAWAKEPERIOD);
        if (param instanceof BigDecimal) {
            maxAwakePeriod = ((BigDecimal) param).intValue();
        }

        param = getConfig().get(CONFIGURATION_SISNODE);
        if (param instanceof BigDecimal) {
            sucNode = ((BigDecimal) param).intValue();
        } else {
            sucNode = 0;
        }

        // Network security keys
        networkSecurityKeys = new ZWaveSecurityNetworkKeys();
        for (ZWaveKeyType networkKeyType : ZWaveKeyType.valuesWeakestToStrongest(false)) {
            String networkKeyHex = null;
            param = getConfig().get(networkKeyType.getControllerConstantName());
            if (param instanceof String) {
                networkKeyHex = (String) param;
            }
            if (networkKeyHex != null && networkKeyHex.length() > 0) {
                // Sanity check the key data
                // NOTE: if the data is bad, some sort of runtime error will be thrown
                // This isn't good as init will halt and we will have to debug this situation
                // We don't regenerate keys automatically as they may have been distributed already
                byte[] keyBytes = ZWaveSecurity0CommandClass.hexToBytes(networkKeyHex);
                SecretKey networkKey = new SecretKeySpec(keyBytes, ZWaveSecurity0CommandClass.AES);
                // Key is good, add it to the table
                networkSecurityKeys.addKey(networkKeyType, networkKey);
            }
        }

        // Init Crypto if it hasn't been done yet
        if (ZWaveCryptoOperationsFactory.isInitialized() == false) {
            // Crypto init is slow on some platforms so run it in the background
            Thread cryptoInitThread = new CryptoInitThread(networkSecurityKeys);
            cryptoInitThread.start();
        }

        // Create the file the user adds S2 device DSKs to before inclusion
        new ZWaveS2DskFile().createIfMissing();

        param = getConfig().get(CONFIGURATION_HEALTIME);
        if (param instanceof BigDecimal) {
            healTime = ((BigDecimal) param).intValue();
        } else {
            healTime = -1;
        }

        // We must set the state
        updateStatus(ThingStatus.OFFLINE, ThingStatusDetail.BRIDGE_OFFLINE, ZWaveBindingConstants.OFFLINE_CTLR_OFFLINE);
    }

    private void logBuildInfo() {
        Bundle bundle = FrameworkUtil.getBundle(getClass());
        if (bundle == null) {
            return;
        }
        String lastModified = bundle.getHeaders().get("Bnd-LastModified");
        String buildTime = lastModified;
        try {
            Instant buildInstant = Instant.ofEpochMilli(Long.parseLong(lastModified));
            buildTime = buildInstant + " " + formatBuildAge(buildInstant, Instant.now());
        } catch (NumberFormatException e) {
            // log the raw header value
        }
        logger.debug("ZWave binding version {} built {}", bundle.getVersion(), buildTime);
    }

    static String formatBuildAge(Instant buildTime, Instant now) {
        Duration age = Duration.between(buildTime, now);
        if (age.isNegative()) {
            age = Duration.ZERO;
        }
        if (age.toMinutes() < 60) {
            long minutes = age.toMinutes();
            return "(" + minutes + (minutes == 1 ? " minute" : " minutes") + " ago)";
        } else if (age.toHours() < 24) {
            long hours = age.toHours();
            return "(" + hours + (hours == 1 ? " hour" : " hours") + " ago)";
        }
        return "(more than 1 day ago)";
    }

    public ZWaveController getController() {
        return controller;
    }

    /**
     * Common initialisation point for all ZWave controllers.
     * Called by bridges after they have initialised their interfaces.
     *
     */
    protected void initializeNetwork() {
        logger.debug("Initialising ZWave controller");

        // Create config parameters
        Map<String, String> config = new HashMap<String, String>();
        config.put("masterController", isMaster.toString());
        config.put("sucNode", sucNode.toString());
        config.put("secureInclusion", secureInclusionMode.toString());
        config.put("wakeupDefaultPeriod", wakeupDefaultPeriod.toString());
        config.put("maxAwakePeriod", maxAwakePeriod.toString());

        controller = new ZWaveController(this, config, networkSecurityKeys);
        controller.addEventListener(this);

        // Set controller properties for Network Map since it will not be healed
        getThing().setProperty(ZWaveBindingConstants.PROPERTY_NEIGHBOURS, sucNode.toString());
        getThing().setProperty(ZWaveBindingConstants.PROPERTY_NODEID, sucNode.toString());

        // Add any listeners that were registered before the manager was registered
        synchronized (listeners) {
            for (ZWaveEventListener listener : listeners) {
                controller.addEventListener(listener);
            }
        }

        initializeHeal();
    }

    /**
     * Common stopping point for all ZWave controllers.
     * Called by bridges when their interfaces are unavailable.
     */
    protected void stopNetwork() {
        logger.debug("Stopping ZWave network");
        if (healJob != null) {
            healJob.cancel(true);
            healJob = null;
        }

        ZWaveController controller = this.controller;
        if (controller != null) {
            this.controller = null;
            synchronized (listeners) {
                for (ZWaveEventListener listener : listeners) {
                    controller.removeEventListener(listener);
                }
            }
            controller.removeEventListener(this);
            controller.shutdown();
        }
        logger.debug("ZWave network stopped");
    }

    private void initializeHeal() {
        if (healJob != null) {
            healJob.cancel(true);
            healJob = null;
        }

        if (healTime >= 0 && healTime <= 23) {
            Runnable healRunnable = new Runnable() {
                @Override
                public void run() {
                    if (controller == null) {
                        return;
                    }
                    logger.debug("Starting network mesh heal for controller {}.", getThing().getUID());
                    for (ZWaveNode node : controller.getNodes()) {
                        if (node.getDeviceClass().getSpecificDeviceClass() != Specific.SPECIFIC_TYPE_PC_CONTROLLER) {
                            node.healNode();
                        }
                    }
                }
            };

            Calendar cal = Calendar.getInstance();
            int hours = healTime - cal.get(Calendar.HOUR_OF_DAY);
            if (hours < 0) {
                hours += 24;
            }

            logger.debug("Scheduling network mesh heal for {} hours time.", hours);

            healJob = scheduler.scheduleAtFixedRate(healRunnable, hours, 24, TimeUnit.HOURS);
        }
    }

    @Override
    public void dispose() {
        scheduler.submit(() -> {
            disposeSchedulerJob();
        });
    }

    /**
     * Execute long running disposal actions on a background thread
     */
    private void disposeSchedulerJob() {
        if (healJob != null) {
            healJob.cancel(true);
            healJob = null;
        }

        ZWaveController controller = this.controller;
        if (controller != null) {
            this.controller = null;
            synchronized (listeners) {
                for (ZWaveEventListener listener : listeners) {
                    controller.removeEventListener(listener);
                }
            }
            controller.removeEventListener(this);
            controller.shutdown();
        }
    }

    @Override
    public void handleConfigurationUpdate(Map<String, Object> configurationParameters)
            throws ConfigValidationException {
        logger.debug("Controller Configuration update received");

        // Perform checking on the configuration
        validateConfigurationParameters(configurationParameters);

        boolean reinitialise = false;

        Configuration configuration = editConfiguration();
        for (Entry<String, Object> configurationParameter : configurationParameters.entrySet()) {
            Object value = configurationParameter.getValue();
            // Ignore any configuration parameters that have not changed
            if (Objects.equals(configurationParameter.getValue(), configuration.get(configurationParameter.getKey()))) {
                logger.debug("Controller Configuration update ignored {} to {} ({})", configurationParameter.getKey(),
                        value, value == null ? "null" : value.getClass().getSimpleName());
                continue;
            }

            logger.debug("Controller Configuration update {} to {}", configurationParameter.getKey(), value);
            if (value == null) {
                continue;
            }

            String[] cfg = configurationParameter.getKey().split("_");
            if ("controller".equals(cfg[0])) {
                if (controller == null) {
                    logger.debug("Trying to send controller command, but controller is not initialised");
                    continue;
                }

                if (cfg[1].equals("suc") && value instanceof Boolean) {
                    // TODO: Do we need to set this immediately
                } else if (cfg[1].equals("inclusiontimeout") && value instanceof BigDecimal) {
                    reinitialise = true;
                } else if (cfg[1].equals("maxawakeperiod") && value instanceof BigDecimal) {
                    controller.updateControllerProperty(((BigDecimal) value).intValue());
                }
            }
            if ("security".equals(cfg[0])) {
                if (cfg[1].equals("networkkey")) {
                    value = formatKey((String) value);
                    reinitialise = true;
                }
            }

            if ("port".equals(cfg[0])) {
                reinitialise = true;
            }

            if ("heal".equals(cfg[0])) {
                healTime = ((BigDecimal) value).intValue();
                initializeHeal();
            }

            configuration.put(configurationParameter.getKey(), value);
        }

        // Persist changes
        updateConfiguration(configuration);

        if (reinitialise == true) {
            dispose();
            initialize();
        }
    }

    /**
     * Format the key here so it's presented nicely and consistently to the user!
     */
    private static String formatKey(String value) {
        String hexString = value;
        hexString = hexString.replace("0x", "");
        hexString = hexString.replace(",", "");
        hexString = hexString.replace(" ", "");
        hexString = hexString.toUpperCase();
        if ((hexString.length() % 2) != 0) {
            hexString += "0";
        }

        int arrayLength = (int) Math.ceil(((hexString.length() / 2)));
        String[] result = new String[arrayLength];

        int j = 0;
        StringBuilder builder = new StringBuilder();
        int lastIndex = result.length - 1;
        for (int i = 0; i < lastIndex; i++) {
            builder.append(hexString.substring(j, j + 2) + " ");
            j += 2;
        }
        builder.append(hexString.substring(j));
        return builder.toString();
    }

    @Override
    public void handleCommand(ChannelUID channelUID, Command command) {
    }

    public void startDeviceDiscovery() {
        if (controller == null) {
            return;
        }

        int inclusionMode = 2;
        Object param = getConfig().get(CONFIGURATION_INCLUSION_MODE);
        if (param instanceof BigDecimal) {
            inclusionMode = ((BigDecimal) param).intValue();
        }

        controller.requestAddNodesStart(inclusionMode);
    }

    public void stopDeviceDiscovery() {
        if (controller == null) {
            return;
        }
        controller.requestInclusionStop();
    }

    private void updateControllerProperties() {
        Configuration configuration = editConfiguration();
        configuration.put(ZWaveBindingConstants.CONFIGURATION_SISNODE, controller.getSucId());
        try {
            // If the thing is defined statically, then this will fail and we will never start!
            updateConfiguration(configuration);
        } catch (IllegalStateException e) {
            // Eat it...
        }
    }

    @Override
    public void ZWaveIncomingEvent(ZWaveEvent event) {
        if (event instanceof ZWaveNetworkStateEvent) {
            logger.debug("Controller: Incoming Network State Event {}",
                    ((ZWaveNetworkStateEvent) event).getNetworkState());
            if (((ZWaveNetworkStateEvent) event).getNetworkState() == true) {
                updateStatus(ThingStatus.ONLINE);
                updateControllerProperties();
            } else {
                updateStatus(ThingStatus.OFFLINE, ThingStatusDetail.BRIDGE_OFFLINE,
                        ZWaveBindingConstants.OFFLINE_CTLR_OFFLINE);
            }
        }

        if (event instanceof ZWaveNetworkEvent) {
            ZWaveNetworkEvent networkEvent = (ZWaveNetworkEvent) event;

            switch (networkEvent.getEvent()) {
                case NodeRoutingInfo:
                    if (networkEvent.getNodeId() == getOwnNodeId()) {
                        updateNeighbours();
                    }
                    break;

                default:
                    break;
            }
        }
    }

    protected void incomingMessage(SerialMessage serialMessage) {
        if (controller == null) {
            return;
        }
        controller.incomingPacket(serialMessage);
    }

    public int getOwnNodeId() {
        if (controller == null) {
            return 0;
        }
        return controller.getOwnNodeId();
    }

    public ZWaveNode getNode(int node) {
        if (controller == null) {
            return null;
        }

        return controller.getNode(node);
    }

    public Collection<ZWaveNode> getNodes() {
        if (controller == null) {
            return null;
        }
        return controller.getNodes();
    }

    /**
     * Transmits the {@link ZWaveCommandClassTransactionPayload} to a Node.
     * This will not wait for the transaction response.
     *
     * @param transaction the {@link ZWaveCommandClassTransactionPayload} message to send.
     */
    public void sendData(ZWaveCommandClassTransactionPayload transaction) {
        if (controller == null) {
            return;
        }
        controller.sendData(transaction);
    }

    public boolean addEventListener(ZWaveEventListener listener) {
        synchronized (listeners) {
            listeners.add(listener);
        }

        if (controller == null) {
            logger.debug("Attempting to add listener when controller is null");
            return false;
        }
        controller.addEventListener(listener);
        return true;
    }

    public boolean removeEventListener(ZWaveEventListener listener) {
        synchronized (listeners) {
            listeners.remove(listener);
        }

        if (controller == null) {
            return false;
        }
        controller.removeEventListener(listener);
        return true;
    }

    /**
     * Gets the default wakeup period configured for this network
     *
     * @return the default wakeup, or null if not set
     */
    public Integer getDefaultWakeupPeriod() {
        return wakeupDefaultPeriod;
    }

    public UID getUID() {
        return thing.getUID();
    }

    public void removeFailedNode(int nodeId) {
        if (controller == null) {
            return;
        }
        controller.requestRemoveFailedNode(nodeId);
    }

    public void checkNodeFailed(int nodeId) {
        if (controller == null) {
            return;
        }
        controller.requestIsFailedNode(nodeId);
    }

    public void replaceFailedNode(int nodeId) {
        if (controller == null) {
            return;
        }
        controller.requestReplaceFailedNode(nodeId);
    }

    public void pingNode(int nodeId) {
        if (controller == null) {
            return;
        }
        controller.requestPingNode(nodeId);
    }

    public void reinitialiseNode(int nodeId) {
        if (controller == null) {
            return;
        }
        controller.reinitialiseNode(nodeId);
    }

    public String healNode(int nodeId) {
        if (controller == null) {
            return "Controller is null, Heal not possible.";
        }
        ZWaveNode node = controller.getNode(nodeId);
        if (node == null) {
            logger.debug("NODE {}: Can't be found!", nodeId);
            return "Node not found, Heal not possible.";
        }

        node.healNode();

        return "Rebuilding route tables started on node " + nodeId;
    }

    public boolean isControllerMaster() {
        return isMaster;
    }

    private void updateNeighbours() {
        if (controller == null) {
            return;
        }

        ZWaveNode node = getNode(getOwnNodeId());
        if (node == null) {
            return;
        }

        String neighbours = "";
        for (Integer neighbour : node.getNeighbors()) {
            if (neighbours.length() != 0) {
                neighbours += ',';
            }
            neighbours += neighbour;
        }
        getThing().setProperty(ZWaveBindingConstants.PROPERTY_NEIGHBOURS, neighbours);
        getThing().setProperty(ZWaveBindingConstants.PROPERTY_NODEID, Integer.toString(getOwnNodeId()));
    }

    /**
     * Gets the home ID associated with the controller.
     *
     * @return the home ID
     */
    public int getHomeId() {
        return controller.getHomeId();
    }

    private class CryptoInitThread extends Thread {
        private ZWaveSecurityNetworkKeys networkSecurityKeys;

        private CryptoInitThread(ZWaveSecurityNetworkKeys networkSecurityKeys) {
            super("ZWaveNetworkKeyGenerateThread");
            this.networkSecurityKeys = networkSecurityKeys;
        }

        @Override
        public void run() {
            ZWaveCryptoOperations cryptoOperations = null;
            try {
                /*
                 * ZWaveCryptoOperationsFactory.initFromConfig() can be slow as the spec very specific about how entropy
                 * is gathered and how keys are to be generated (rightfully so as these keys will typically be used for
                 * many years) see CC:009F.01.00.11.015 ZWaveCryptoOperationsFactory.initFromConfig() is slow as it
                 * requires entropy gathering and will block until that is complete
                 */
                ZWaveCryptoOperationsFactory.initFromConfig(networkSecurityKeys);
                cryptoOperations = ZWaveCryptoOperationsFactory.getCryptoProvider();
            } catch (RuntimeException e) {
                logger.error("Error key load and crypto init", exceptionToLog(logger, e));
            }
            if (cryptoOperations == null) {
                return;
            }
            for (ZWaveKeyType networkKeyType : networkSecurityKeys.missingKeys()) {
                try {
                    byte[] networkKeyBytes = generateNetworkAesKey(cryptoOperations, networkKeyType,
                            ZWaveCryptoOperations.NETWORK_SECURITY_AES_KEY_SIZE_IN_BITS);
                    SecretKey networkKey = new SecretKeySpec(networkKeyBytes, ZWaveSecurity0CommandClass.AES);
                    // The key is useless if we can't save it. Persist, then set
                    Configuration configuration = editConfiguration();
                    configuration.put(networkKeyType.getControllerConstantName(), asHex(networkKeyBytes));
                    updateConfiguration(configuration);
                    // Key persisted, set it for usage
                    networkSecurityKeys.addKey(networkKeyType, networkKey);
                    logger.debug("Generated new key for {}", networkKeyType);
                } catch (RuntimeException e) {
                    logger.error("Error during key generation or storage for {}.  Key will be unusable", networkKeyType,
                            exceptionToLog(logger, e));
                }
            }
        }

        private byte[] generateNetworkAesKey(ZWaveCryptoOperations cryptoOperations, ZWaveKeyType networkKeyType,
                int sizeInBits) {
            logger.debug("No network key found for {} - generating", networkKeyType);
            long startTime = System.nanoTime();
            // CC:009F.01.00.11.015 The PRNG MUST be used for:
            // Generating new network keys when provisioning a new network
            byte[] keyBytes = new byte[sizeInBits / 8];
            cryptoOperations.fillFromPrng(keyBytes);
            logger.debug("{} key generation took {}ms", networkKeyType,
                    TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startTime));
            return keyBytes;
        }
    }

    public static String asHex(byte[] keyBytes) {
        return HexFormat.of().formatHex(keyBytes);
    }
}
