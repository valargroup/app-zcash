// A second USB interface for a run's traffic, next to HID: two bulk endpoints, and messages that
// are a two-byte length and then their bytes.
//
// HID moves one 64-byte report for each exchange between the secure element and the USB chip, and
// the host may only offer or ask for a report once a millisecond. A bulk endpoint has no such
// wait, and the app can ask the USB chip to move more than one packet in an exchange.

#ifndef LINK_H
#define LINK_H

#include <stdbool.h>
#include <stdint.h>

// The top bit of a message's length marks a failed run, and the message is then its status word.
#define LINK_FAILED 0x8000

// Adds the interface to the USB device. Call once USB has started and before the app reads its
// first event, so that the host finds the interface when it reads the device's descriptors.
void link_register(void);

// Sets how many bytes the app asks the USB chip to gather from the host in one exchange, and how
// many it hands the chip to send in one. A packet is 64 bytes, and an exchange holds 255 at most.
void link_sizes(uint8_t gather, uint8_t hand);

// Reads one event from the USB chip and acts on it, as io_legacy_apdu_rx does and with one system
// call fewer. Returns what io_legacy_apdu_rx returns.
int link_event(void);

// Bytes the caller keeps free before a message it sends: see link_send.
#define LINK_ROOM 6

// Starts sending the message whose length and bytes are at `message`, and takes the host's next
// message at `into`, which holds `max` bytes. Both go on as the app reads events. The link writes
// over the LINK_ROOM bytes before `message` and over the message as it goes out.
void link_send(uint8_t* message, uint16_t length, uint8_t* into, uint16_t max);

// Whether the message is sent.
bool link_sent(void);

// Whether the host's message is in. Its bytes then follow the two of its length at `into`.
bool link_received(void);

#endif
