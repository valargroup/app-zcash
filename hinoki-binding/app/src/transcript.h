// The proof's transcript: one running BLAKE2s hash that takes every message and gives every
// challenge, as the prover's `Blake2sTranscript`. Everything it takes is in the proof, so nothing
// here is secret.

#ifndef TRANSCRIPT_H
#define TRANSCRIPT_H

#include <stdint.h>

#include "blake2s.h"

typedef blake2s_t transcript_t;

// Starts a transcript in the domain `domain`.
void transcript_start(transcript_t* t, const char* domain);

// Takes a message, as the prover's `absorb_slice`.
void transcript_absorb(transcript_t* t, const void* message, uint32_t length);

// Starts a message of `length` bytes that comes in parts, and takes the next part of it. The
// parts together are one transcript_absorb.
void transcript_absorb_open(transcript_t* t, uint32_t length);
void transcript_absorb_part(transcript_t* t, const void* part, uint32_t length);

// Draws `length` bytes, as the prover's `fill_sampling_bytes`.
void transcript_sample(transcript_t* t, void* out, uint32_t length);

// Draws a value of Pallas's base field, as the prover's `sample`.
void transcript_field(transcript_t* t, uint64_t out[4]);

// Draws a value of the 64-bit field's extension, as the prover's `Fq2::sample`.
void transcript_small(transcript_t* t, uint64_t out[2]);

// Finds and takes the nonce of a round's proof of work, as the prover's `sumcheck::grind`.
uint64_t transcript_work(transcript_t* t);

// Finds and takes the nonce of the opening's proof of work, the hash that starts with `bits`
// zero bits, as the prover's `Blake2sTranscript::grind`.
uint64_t transcript_grind(transcript_t* t, uint32_t bits);

#endif
