#pragma once

/* Test router only. Enter your actual Wi-Fi password before building. */
#define BRIDGE_WIFI_SSID       "TP-Link_A986"
#define BRIDGE_WIFI_PASSWORD   "50864102"

/* Ethernet subnet must differ from the Wi-Fi subnet. */
#define BRIDGE_ETH_IP          "192.168.10.1"
#define BRIDGE_ETH_NETMASK     "255.255.255.0"

/* From the original Auto Packing board configuration. */
#define LAN_POWER_EN_GPIO      16
#define ETH_PHY_ADDRESS        1
#define ETH_PHY_RESET_GPIO     5
#define ETH_MDC_GPIO           23
#define ETH_MDIO_GPIO          18
#define ETH_RMII_CLOCK_GPIO    0
