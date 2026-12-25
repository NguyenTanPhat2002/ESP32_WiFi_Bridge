#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_eth.h"
#include "esp_eth_mac_esp.h"
#include "esp_eth_phy.h"
#include "esp_eth_netif_glue.h"
#include "nvs_flash.h"
#include "sdkconfig.h"
#include "lwip/inet.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcpip.h"
#include "esp_netif_net_stack.h"
#include "ping/ping_sock.h"
#include "bridge_config.h"

#if !defined(CONFIG_LWIP_IP_FORWARD) || !CONFIG_LWIP_IP_FORWARD
#error "Enable CONFIG_LWIP_IP_FORWARD in sdkconfig/menuconfig"
#endif

static const char *TAG = "PLC_BRIDGE";
static esp_netif_t *s_wifi_netif;
static esp_netif_t *s_eth_netif;
static esp_eth_handle_t s_eth_handle;

/* Diagnostic only: no change to PLC data or forwarding configuration. */
#define PLC_DIAG_IP "192.168.10.39"
static const char *TAG_DIAG = "PLC_DIAG";


/* POC packet trace: observe headers only; keep original lwIP callbacks. */
static const char *TAG_TRACE = "PLC_TRACE";
#define TRACE_PC_IP "192.168.0.102"

typedef struct {
    struct netif *netif;
    netif_input_fn original_input;
    netif_linkoutput_fn original_output;
    netif_output_fn original_ip4_output;
    const char *name;
} trace_if_t;

static trace_if_t s_trace_wifi = {.name = "WIFI"};
static trace_if_t s_trace_eth = {.name = "ETH"};
static uint32_t s_trace_pc, s_trace_plc, s_trace_gateway;

static trace_if_t *trace_get(struct netif *n)
{
    return n == s_trace_wifi.netif ? &s_trace_wifi :
           n == s_trace_eth.netif ? &s_trace_eth : NULL;
}

static bool trace_header(const trace_if_t *t, const char *direction,
                         const struct pbuf *p)
{
    /* Ethernet frames supplied by ESP-IDF drivers; no payload dumping. */
    uint8_t b[82];
    if (!p || p->tot_len < 14) return false;
    uint16_t count = p->tot_len < sizeof(b) ? p->tot_len : sizeof(b);
    if (pbuf_copy_partial(p, b, count, 0) != count) return false;
    unsigned off = 14;
    unsigned type = ((unsigned)b[12] << 8) | b[13];
    if ((type == 0x8100 || type == 0x88a8) && count >= 18) {
        type = ((unsigned)b[16] << 8) | b[17];
        off = 18;
    }
    uint32_t src, dst;
    if (type == 0x0806 && count >= off + 28 &&
        b[off+4] == 6 && b[off+5] == 4) {
        memcpy(&src, b+off+14, 4);
        memcpy(&dst, b+off+24, 4);
        if (src != s_trace_plc && dst != s_trace_plc &&
            src != s_trace_gateway && dst != s_trace_gateway) return false;
        ESP_LOGI(TAG_TRACE, "%s %s ARP op=%u %u.%u.%u.%u -> %u.%u.%u.%u",
                 t->name, direction, ((unsigned)b[off+6]<<8)|b[off+7],
                 b[off+14], b[off+15], b[off+16], b[off+17],
                 b[off+24], b[off+25], b[off+26], b[off+27]);
        return true;
    }
    if (type != 0x0800 || count < off+20 || (b[off] >> 4) != 4) return false;
    unsigned ihl = (b[off] & 15U)*4U;
    if (ihl < 20 || count < off+ihl) return false;
    memcpy(&src, b+off+12, 4);
    memcpy(&dst, b+off+16, 4);
    if (!((src == s_trace_pc && dst == s_trace_plc) ||
          (src == s_trace_plc && dst == s_trace_pc) ||
          (src == s_trace_gateway && dst == s_trace_plc) ||
          (src == s_trace_plc && dst == s_trace_gateway))) return false;
    unsigned proto = b[off+9], ttl = b[off+8];
    unsigned l4 = off+ihl;
    unsigned frag = ((unsigned)b[off+6]<<8)|b[off+7];
    unsigned sport=0, dport=0, flags=0, seq=0;
    if (!(frag & 0x1fff)) {
        if (proto == 6 && count >= l4+14) {
            sport = ((unsigned)b[l4]<<8)|b[l4+1];
            dport = ((unsigned)b[l4+2]<<8)|b[l4+3];
            flags = b[l4+13];
        } else if (proto == 1 && count >= l4+8) {
            flags = b[l4]; /* ICMP type: 8 request, 0 reply. */
            seq = ((unsigned)b[l4+6]<<8)|b[l4+7];
        }
    }
    ESP_LOGI(TAG_TRACE, "%s %s IPv4 %u.%u.%u.%u -> %u.%u.%u.%u proto=%u ttl=%u sport=%u dport=%u flags/type=0x%02x seq=%u",
             t->name, direction,
             b[off+12], b[off+13], b[off+14], b[off+15],
             b[off+16], b[off+17], b[off+18], b[off+19],
             proto, ttl, sport, dport, flags, seq);
    return true;
}

static err_t trace_input(struct pbuf *p, struct netif *n)
{
    trace_if_t *t = trace_get(n);
    if (!t || !t->original_input) return ERR_IF;
    bool logged = trace_header(t, "RX", p);
    err_t err = t->original_input(p,n);
    if (logged && err != ERR_OK) ESP_LOGW(TAG_TRACE, "%s RX callback err=%d", t->name, (int)err);
    return err;
}

static err_t trace_output(struct netif *n, struct pbuf *p)
{
    trace_if_t *t = trace_get(n);
    if (!t || !t->original_output) return ERR_IF;
    bool logged = trace_header(t, "TX", p);
    err_t err = t->original_output(n,p);
    if (logged && err != ERR_OK) ESP_LOGW(TAG_TRACE, "%s TX callback err=%d", t->name, (int)err);
    return err;
}

/* IPv4 output receives the IP packet before ARP adds an Ethernet header.
 * Forwarded RX buffers can be PBUF_REF (no writable header headroom).
 * Copy only the test PC <-> PLC flow into a PBUF_RAM with PBUF_LINK headroom.
 * Keep lwIP routing, TTL, checksums and ARP unchanged; no NAT or proxy. */
static err_t bridge_ip4_output(struct netif *n, struct pbuf *p,
                              const ip4_addr_t *dest)
{
    trace_if_t *t = trace_get(n);
    if (!t || !t->original_ip4_output) return ERR_IF;
    uint8_t hdr[20];
    if (!p || p->tot_len < sizeof(hdr) ||
        pbuf_copy_partial(p, hdr, sizeof(hdr), 0) != sizeof(hdr) ||
        (hdr[0] >> 4) != 4) {
        return t->original_ip4_output(n, p, dest);
    }
    uint32_t src, dst;
    memcpy(&src, hdr + 12, sizeof(src));
    memcpy(&dst, hdr + 16, sizeof(dst));
    bool forward_test =
    (t == &s_trace_eth && dst == s_trace_plc) ||
    (t == &s_trace_wifi && src == s_trace_plc);
    if (!forward_test) return t->original_ip4_output(n, p, dest);

    ESP_LOGI("PLC_FIX", "%s IP OUT: %u.%u.%u.%u -> %u.%u.%u.%u ttl=%u pbuf_type=%u len=%u",
             t->name, hdr[12], hdr[13], hdr[14], hdr[15],
             hdr[16], hdr[17], hdr[18], hdr[19], hdr[8],
             (unsigned)p->type_internal, (unsigned)p->tot_len);
    struct pbuf *copy = pbuf_clone(PBUF_LINK, PBUF_RAM, p);
    if (!copy) {
        ESP_LOGW("PLC_FIX", "%s cannot allocate TX buffer", t->name);
        return ERR_MEM;
    }
    err_t err = t->original_ip4_output(n, copy, dest);
    /* ARP may retain its own reference if resolution is pending. */
    pbuf_free(copy);
    ESP_LOGI("PLC_FIX", "%s IP OUT cloned result=%d", t->name, (int)err);
    return err;
}

/* Install from lwIP tcpip thread, after both netifs have started. */
static void trace_install(void *arg)
{
    (void)arg;
    s_trace_pc = ipaddr_addr(TRACE_PC_IP);
    s_trace_plc = ipaddr_addr(PLC_DIAG_IP);
    s_trace_gateway = ipaddr_addr(BRIDGE_ETH_IP);
    trace_if_t *ifs[] = {&s_trace_wifi, &s_trace_eth};
    esp_netif_t *espifs[] = {s_wifi_netif, s_eth_netif};
    for (unsigned i=0; i<2; i++) {
        trace_if_t *t = ifs[i];
        struct netif *n = esp_netif_get_netif_impl(espifs[i]);
        if (!n || !n->input || !n->linkoutput || !n->output) {
            ESP_LOGE(TAG_TRACE, "%s netif not ready", t->name);
            continue;
        }
        if (n->input == trace_input || n->linkoutput == trace_output) continue;
        t->netif = n;
        t->original_input = n->input;
        t->original_output = n->linkoutput;
        t->original_ip4_output = n->output;
        n->input = trace_input;
        n->linkoutput = trace_output;
        n->output = bridge_ip4_output;
        ESP_LOGI(TAG_TRACE, "%s hooks ready, up=%d link=%d", t->name,
                 !!netif_is_up(n), !!netif_is_link_up(n));
    }
    ESP_LOGI("PLC_FIX", "IPv4 TX buffer workaround installed for test PC/PLC; NAT unchanged");
    ESP_LOGI(TAG_TRACE, "IP_FORWARD=%d PC=%s PLC=%s; headers only", IP_FORWARD,
             TRACE_PC_IP, PLC_DIAG_IP);
}

static void diag_ping_success(esp_ping_handle_t hdl, void *arg)
{
    (void)arg;
    uint16_t seq = 0;
    uint32_t elapsed = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seq, sizeof(seq));
    esp_ping_get_profile(hdl, ESP_PING_PROF_TIMEGAP, &elapsed, sizeof(elapsed));
    ESP_LOGI(TAG_DIAG, "ETH -> PLC %s: reply seq=%u time=%lu ms",
             PLC_DIAG_IP, (unsigned)seq, (unsigned long)elapsed);
}

static void diag_ping_timeout(esp_ping_handle_t hdl, void *arg)
{
    (void)arg;
    uint16_t seq = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seq, sizeof(seq));
    ESP_LOGW(TAG_DIAG, "ETH -> PLC %s: timeout seq=%u",
             PLC_DIAG_IP, (unsigned)seq);
}

static void diag_ping_end(esp_ping_handle_t hdl, void *arg)
{
    (void)arg;
    uint32_t tx = 0, rx = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_REQUEST, &tx, sizeof(tx));
    esp_ping_get_profile(hdl, ESP_PING_PROF_REPLY, &rx, sizeof(rx));
    ESP_LOGI(TAG_DIAG, "ETH -> PLC summary: sent=%lu received=%lu",
             (unsigned long)tx, (unsigned long)rx);
    if (rx == 0) {
        ESP_LOGW(TAG_DIAG, "No local Ethernet reply; check LAN8720 data path, cable and PLC.");
    } else if (rx < tx) {
        ESP_LOGW(TAG_DIAG, "Local Ethernet packet loss; diagnose before forwarding tests.");
    } else {
        ESP_LOGI(TAG_DIAG, "Local Ethernet ping passed; test PC -> PLC forwarding and PLC gateway next.");
    }
    esp_ping_delete_session(hdl);
}

static void plc_diag_task(void *arg)
{
    (void)arg;
    esp_netif_ip_info_t eth_ip = {0}, wifi_ip = {0};
    /* Test after both interfaces are up to reproduce the real bridge mode. */
    for (;;) {
        if (esp_netif_is_netif_up(s_eth_netif) &&
            esp_netif_is_netif_up(s_wifi_netif) &&
            esp_netif_get_ip_info(s_eth_netif, &eth_ip) == ESP_OK &&
            esp_netif_get_ip_info(s_wifi_netif, &wifi_ip) == ESP_OK &&
            eth_ip.ip.addr != 0 && wifi_ip.ip.addr != 0) {
            break;
        }
        ESP_LOGI(TAG_DIAG, "Waiting for Ethernet link and Wi-Fi IP...");
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
    vTaskDelay(pdMS_TO_TICKS(2000));
    if (tcpip_callback(trace_install, NULL) != ERR_OK) {
        ESP_LOGE(TAG_TRACE, "Failed to schedule trace installation");
    }
    vTaskDelay(pdMS_TO_TICKS(500));
    int idx = esp_netif_get_netif_impl_index(s_eth_netif);
    if (idx <= 0) {
        ESP_LOGE(TAG_DIAG, "Cannot obtain Ethernet interface index: %d", idx);
        vTaskDelete(NULL);
        return;
    }
    esp_ping_config_t config = ESP_PING_DEFAULT_CONFIG();
    if (!ipaddr_aton(PLC_DIAG_IP, &config.target_addr)) {
        ESP_LOGE(TAG_DIAG, "Invalid PLC_DIAG_IP");
        vTaskDelete(NULL);
        return;
    }
    config.interface = (uint32_t)idx;
    config.count = 10;
    config.interval_ms = 1000;
    config.timeout_ms = 1000;
    esp_ping_callbacks_t callbacks = {
        .on_ping_success = diag_ping_success,
        .on_ping_timeout = diag_ping_timeout,
        .on_ping_end = diag_ping_end,
        .cb_args = NULL,
    };
    esp_ping_handle_t ping = NULL;
    ESP_LOGI(TAG_DIAG, "Starting 10 pings: Ethernet " IPSTR " -> %s (netif=%d)",
             IP2STR(&eth_ip.ip), PLC_DIAG_IP, idx);
    esp_err_t err = esp_ping_new_session(&config, &callbacks, &ping);
    if (err == ESP_OK) {
        err = esp_ping_start(ping);
        if (err != ESP_OK) {
            ESP_LOGE(TAG_DIAG, "esp_ping_start failed: %s", esp_err_to_name(err));
            esp_ping_delete_session(ping);
        }
    } else {
        ESP_LOGE(TAG_DIAG, "esp_ping_new_session failed: %s", esp_err_to_name(err));
    }
    vTaskDelete(NULL);
}


static void event_handler(void *arg, esp_event_base_t base,
                          int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_err_t err = esp_wifi_connect();
        if (err != ESP_OK) ESP_LOGW(TAG, "Wi-Fi connect: %s", esp_err_to_name(err));
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGW(TAG, "Wi-Fi disconnected; reconnecting");
        esp_err_t err = esp_wifi_connect();
        if (err != ESP_OK) ESP_LOGW(TAG, "Wi-Fi reconnect: %s", esp_err_to_name(err));
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *e = data;
        if (e == NULL) return;
        ESP_LOGI(TAG, "Wi-Fi IP=" IPSTR " mask=" IPSTR " gateway=" IPSTR,
                 IP2STR(&e->ip_info.ip), IP2STR(&e->ip_info.netmask),
                 IP2STR(&e->ip_info.gw));
        esp_netif_ip_info_t eth_ip;
        if (esp_netif_get_ip_info(s_eth_netif, &eth_ip) == ESP_OK) {
            uint32_t common_mask = eth_ip.netmask.addr & e->ip_info.netmask.addr;
            if ((eth_ip.ip.addr & common_mask) == (e->ip_info.ip.addr & common_mask)) {
                ESP_LOGE(TAG, "Overlapping Wi-Fi/Ethernet subnets! Change network configuration.");
            }
        }
        ESP_LOGI(TAG, "PC next hop for PLC: " IPSTR, IP2STR(&e->ip_info.ip));
    } else if (base == ETH_EVENT && id == ETHERNET_EVENT_CONNECTED) {
        ESP_LOGI(TAG, "Ethernet link UP");
    } else if (base == ETH_EVENT && id == ETHERNET_EVENT_DISCONNECTED) {
        ESP_LOGW(TAG, "Ethernet link DOWN");
    } else if (base == IP_EVENT && id == IP_EVENT_ETH_GOT_IP) {
        const ip_event_got_ip_t *e = data;
        if (e != NULL) ESP_LOGI(TAG, "Ethernet IP=" IPSTR, IP2STR(&e->ip_info.ip));
    }
}

static void lan_power_start(void)
{
    gpio_config_t cfg = {
        .pin_bit_mask = 1ULL << LAN_POWER_EN_GPIO,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_ENABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&cfg));
    ESP_ERROR_CHECK(gpio_set_level(LAN_POWER_EN_GPIO, 0));
    vTaskDelay(pdMS_TO_TICKS(2000));
    ESP_ERROR_CHECK(gpio_set_level(LAN_POWER_EN_GPIO, 1));
    vTaskDelay(pdMS_TO_TICKS(200));
}

static void ethernet_init(void)
{
    esp_netif_config_t netif_cfg = ESP_NETIF_DEFAULT_ETH();
    s_eth_netif = esp_netif_new(&netif_cfg);
    ESP_ERROR_CHECK(s_eth_netif ? ESP_OK : ESP_ERR_NO_MEM);

    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    eth_esp32_emac_config_t emac_cfg = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    emac_cfg.smi_gpio.mdc_num = ETH_MDC_GPIO;
    emac_cfg.smi_gpio.mdio_num = ETH_MDIO_GPIO;
    emac_cfg.interface = EMAC_DATA_INTERFACE_RMII;
    /* The PHY/oscillator must supply the 50 MHz REF_CLK on GPIO0. */
    emac_cfg.clock_config.rmii.clock_mode = EMAC_CLK_EXT_IN;
    emac_cfg.clock_config.rmii.clock_gpio = ETH_RMII_CLOCK_GPIO;
    esp_eth_mac_t *mac = esp_eth_mac_new_esp32(&emac_cfg, &mac_cfg);
    ESP_ERROR_CHECK(mac ? ESP_OK : ESP_ERR_NO_MEM);

    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.phy_addr = ETH_PHY_ADDRESS;
    phy_cfg.reset_gpio_num = ETH_PHY_RESET_GPIO;
    esp_eth_phy_t *phy = esp_eth_phy_new_lan87xx(&phy_cfg);
    ESP_ERROR_CHECK(phy ? ESP_OK : ESP_ERR_NO_MEM);

    esp_eth_config_t eth_cfg = ETH_DEFAULT_CONFIG(mac, phy);
    ESP_ERROR_CHECK(esp_eth_driver_install(&eth_cfg, &s_eth_handle));
    esp_eth_netif_glue_handle_t glue = esp_eth_new_netif_glue(s_eth_handle);
    ESP_ERROR_CHECK(glue ? ESP_OK : ESP_ERR_NO_MEM);
    ESP_ERROR_CHECK(esp_netif_attach(s_eth_netif, glue));

    esp_err_t err = esp_netif_dhcpc_stop(s_eth_netif);
    if (err != ESP_ERR_ESP_NETIF_DHCP_ALREADY_STOPPED) ESP_ERROR_CHECK(err);
    esp_netif_ip_info_t ip = {0};
    ip.ip.addr = ipaddr_addr(BRIDGE_ETH_IP);
    ip.netmask.addr = ipaddr_addr(BRIDGE_ETH_NETMASK);
    ip.gw.addr = 0; /* No default gateway on the direct PLC-facing interface. */
    ESP_ERROR_CHECK(esp_netif_set_ip_info(s_eth_netif, &ip));
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, event_handler, NULL));
    ESP_ERROR_CHECK(esp_eth_start(s_eth_handle));
    ESP_LOGI(TAG, "LAN8720 configured: %s / %s", BRIDGE_ETH_IP, BRIDGE_ETH_NETMASK);
}

static void wifi_init(void)
{
    s_wifi_netif = esp_netif_create_default_wifi_sta();
    ESP_ERROR_CHECK(s_wifi_netif ? ESP_OK : ESP_ERR_NO_MEM);
    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, event_handler, NULL));

    wifi_config_t cfg = {0};
    snprintf((char *)cfg.sta.ssid, sizeof(cfg.sta.ssid), "%s", BRIDGE_WIFI_SSID);
    snprintf((char *)cfg.sta.password, sizeof(cfg.sta.password), "%s", BRIDGE_WIFI_PASSWORD);
    cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    cfg.sta.pmf_cfg.capable = true;
    cfg.sta.pmf_cfg.required = false;
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &cfg));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
}

void app_main(void)
{

    esp_log_level_set("PLC_TRACE", ESP_LOG_WARN);
    esp_log_level_set("PLC_FIX", ESP_LOG_WARN);
    
    if (strcmp(BRIDGE_WIFI_PASSWORD, "ENTER_YOUR_WIFI_PASSWORD") == 0) {
        ESP_LOGE(TAG, "Set your test router password in main/bridge_config.h first.");
        return;
    }
    /* Do not erase NVS automatically on a reused production board. */
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_LOGI(TAG, "IPv4 routing enabled; no NAT, no PLC protocol processing");
    lan_power_start();
    ethernet_init();
    wifi_init();
    /* lwIP performs IPv4 forwarding; diagnostic task only checks local Ethernet. */
    if (xTaskCreate(plc_diag_task, "plc_diag", 4096, NULL, 4, NULL) != pdPASS) {
        ESP_LOGE(TAG_DIAG, "Cannot create diagnostic task");
    }
}
