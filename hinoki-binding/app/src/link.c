#include "link.h"

#include <string.h>

#include "os.h"
#include "os_io.h"
#include "os_io_legacy.h"
#include "os_io_seph_cmd.h"
#include "seproxyhal_protocol.h"
#include "usbd_core.h"
#include "usbd_ctlreq.h"
#include "usbd_ledger.h"

// The endpoints the SDK's own bulk class (CCID) uses. That class is not in this app.
#define EP_IN 0x83
#define EP_OUT 0x03
#define PACKET 64
// A class number none of the SDK's classes has.
#define LINK_CLASS 0x80

// The SDK's one-event cache (io/src/os_io.c), which no header declares.
extern unsigned char G_io_seph_buffer[OS_IO_SEPH_BUFFER_SIZE + 1];
extern size_t G_io_seph_buffer_size;

static struct {
  USBD_HandleTypeDef* device;
  uint8_t gather;
  uint8_t hand;
  // Whether a piece of the outgoing message is with the USB chip, and what is left after it.
  bool sending;
  uint8_t* out;
  uint16_t out_left;
  // The incoming message so far.
  uint8_t* in;
  uint16_t in_max;
  uint16_t in_have;
} link;

// The length of the whole incoming message with its two length bytes, or 0 before those are in.
static uint16_t in_size(void) {
  if (link.in_have < 2) {
    return 0;
  }
  return 2 + (link.in[0] | link.in[1] << 8);
}

// Asks the USB chip for the next bytes from the host. A message's first packet says how long
// the message is, so only what follows it is asked for in larger pieces.
static void arm(void) {
  uint16_t size = in_size();
  uint16_t want = PACKET;
  if (size > link.in_have) {
    want = size - link.in_have;
    if (want > link.gather) {
      want = link.gather;
    }
  }
  USBD_LL_PrepareReceive(link.device, EP_OUT, NULL, want);
}

// Hands the USB chip the next piece of the outgoing message, if there is one. The chip's command
// is six bytes and then the piece. The SDK's USBD_LL_Transmit sends those as two system calls.
// Here the six are written over the bytes before the piece, which are sent already or are the
// caller's room, and one call sends both.
static void send_piece(void) {
  uint16_t size = link.out_left < link.hand ? link.out_left : link.hand;
  link.sending = size != 0;
  if (size != 0) {
    uint8_t* command = link.out - LINK_ROOM;
    command[0] = SEPROXYHAL_TAG_USB_EP_PREPARE;
    command[1] = (uint8_t)((3 + size) >> 8);
    command[2] = (uint8_t)(3 + size);
    command[3] = EP_IN;
    command[4] = SEPROXYHAL_TAG_USB_EP_PREPARE_DIR_IN;
    command[5] = (uint8_t)size;
    link.out += size;
    link.out_left -= size;
    os_io_tx_cmd(OS_IO_PACKET_TYPE_SEPH, command, LINK_ROOM + size, NULL);
  }
}

// The host has configured the device: start listening.
static USBD_StatusTypeDef on_init(USBD_HandleTypeDef* device, void* cookie) {
  UNUSED(cookie);
  link.device = device;
  link.sending = false;
  link.out_left = 0;
  link.in_have = 0;
  arm();
  return USBD_OK;
}

// The interface has no requests of its own.
static USBD_StatusTypeDef on_setup(USBD_HandleTypeDef* device, void* cookie,
                                   USBD_SetupReqTypedef* request) {
  UNUSED(cookie);
  USBD_CtlError(device, request);
  return USBD_FAIL;
}

// The USB chip has sent the piece it was handed.
static USBD_StatusTypeDef on_data_in(USBD_HandleTypeDef* device, void* cookie, uint8_t endpoint) {
  UNUSED(device);
  UNUSED(cookie);
  UNUSED(endpoint);
  send_piece();
  return USBD_OK;
}

// Bytes from the host. Ones that do not fit are dropped, and the message then never completes.
static USBD_StatusTypeDef on_data_out(USBD_HandleTypeDef* device, void* cookie, uint8_t endpoint,
                                      uint8_t* packet, uint16_t length) {
  UNUSED(device);
  UNUSED(cookie);
  UNUSED(endpoint);
  if (link.in != NULL && !link_received() && length <= link.in_max - link.in_have) {
    memcpy(link.in + link.in_have, packet, length);
    link.in_have += length;
  }
  arm();
  return USBD_OK;
}

static const usbd_end_point_info_t end_points = {
    .ep_in_addr = EP_IN,
    .ep_in_size = PACKET,
    .ep_out_addr = EP_OUT,
    .ep_out_size = PACKET,
    .ep_type = USBD_EP_TYPE_BULK,
};

static const uint8_t descriptor[] = {
    // The interface: vendor specific, two endpoints. Its number is filled in by the SDK.
    USB_LEN_IF_DESC, USB_DESC_TYPE_INTERFACE, 0, 0, 2, 0xff, 0, 0, 0,
    // Each endpoint: bulk, 64-byte packets.
    USB_LEN_EP_DESC, USB_DESC_TYPE_ENDPOINT, EP_IN, USBD_EP_TYPE_BULK, PACKET, 0, 0,
    USB_LEN_EP_DESC, USB_DESC_TYPE_ENDPOINT, EP_OUT, USBD_EP_TYPE_BULK, PACKET, 0, 0,
};

static const usbd_class_info_t class_info = {
    .type = LINK_CLASS,
    .end_point = &end_points,
    .init = on_init,
    .setup = on_setup,
    .data_in = on_data_in,
    .data_out = on_data_out,
    .interface_descriptor = descriptor,
    .interface_descriptor_size = sizeof(descriptor),
};

void link_register(void) {
  link.gather = PACKET;
  link.hand = PACKET;
  USBD_LEDGER_add_profile(&class_info, 0, 0);
}

void link_sizes(uint8_t gather, uint8_t hand) {
  link.gather = gather;
  link.hand = hand;
}

int link_event(void) {
  // The SDK's receive asks for an event, is refused because the app has not ended its turn with
  // the USB chip, ends the turn and asks again. Ending the turn first saves the refused call.
  // An event the SDK has put aside meanwhile is taken first, and its turn is still open.
  if (G_io_seph_buffer_size == 0) {
    os_io_seph_cmd_general_status();
  }
  if (G_io_seph_buffer_size == 0) {
    int length = os_io_seph_se_rx_event(G_io_seph_buffer, sizeof(G_io_seph_buffer), NULL, true, 0);
    if (length > 0) {
      G_io_seph_buffer_size = (size_t)length;
    }
  }
  return io_legacy_apdu_rx(1);
}

void link_send(uint8_t* message, uint16_t length, uint8_t* into, uint16_t max) {
  link.in = into;
  link.in_max = max;
  link.in_have = 0;
  link.out = message;
  link.out_left = length;
  send_piece();
}

bool link_sent(void) {
  return !link.sending;
}

bool link_received(void) {
  uint16_t size = in_size();
  return size != 0 && link.in_have >= size;
}
