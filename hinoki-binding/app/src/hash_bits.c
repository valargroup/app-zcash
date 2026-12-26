#include "hash_bits.h"

#include <string.h>

#include "os_pic.h"
#include "os_utils.h"

// The two runs of addresses: the bits the Pallas relation reads for a word addition, and the
// rest.
enum { WORDS, REST };

static const uint64_t IV[8] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b,
                               0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
                               0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};
static const uint8_t SIGMA[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
};
// The state words of a round's eight mixes.
static const uint8_t MIXED[8][4] = {{0, 4, 8, 12}, {1, 5, 9, 13}, {2, 6, 10, 14}, {3, 7, 11, 15},
                                    {0, 5, 10, 15}, {1, 6, 11, 12}, {2, 7, 8, 13}, {3, 4, 9, 14}};
static const uint8_t ROTATIONS[4] = {32, 24, 16, 63};
// PRF^expand's parameters: a 64-byte digest, no key, and "Zcash_ExpandSeed".
static const uint64_t PARAMETERS[3] = {0x01010040, 0x78455f687361635a, 0x64656553646e6170};
// The bytes of each hash's input.
static const uint8_t LENGTHS[4] = {33, 33, 33, 165};

typedef struct {
  // The table's parts, where the device has them.
  const uint64_t* masks;
  const uint8_t (*kinds)[HASH_BITS_WORDS];
  const uint8_t* mix;  // The next mix's kind.
  hash_bits_put_t put;            // Where the bits go, or none.
  hash_products_put_t products;  // Where the product gates' operands go, or none.
  void* to;
  uint32_t at[2];  // The next address of each run.
  uint32_t gate;   // The next gate's number.
  uint64_t v[16];
} hash_bits_t;

// Hands on the bits of `word` that `mask` names, lowest first, as the next of `run`. `gates`
// says whether a gate writes each of them, as one does a word the circuit worked out and holds
// again: an addition's operand or a digest. An input's bits and a sum's have none.
static void put(hash_bits_t* g, uint32_t run, uint64_t word, uint64_t mask, int gates) {
  g->gate += gates ? (uint32_t)__builtin_popcountll(mask) : 0;
  // Most masks name a word's low bits, up to the mask's top bit.
  uint64_t bits = word & mask;
  uint32_t count = mask == 0 ? 0 : 64 - (uint32_t)__builtin_clzll(mask);
  // The few with a gap take their bits one at a time.
  if ((mask & (mask + 1)) != 0) {
    bits = 0;
    count = 0;
    for (uint32_t i = 0; i < 64; i++) {
      if (mask >> i & 1) {
        bits |= (word >> i & 1) << count++;
      }
    }
  }
  if (count > 0 && g->put != NULL) {
    g->put(g->to, g->at[run], bits, count);
    g->at[run] += count;
  }
}

// Hands on the carries `mask` names of x + y = sum, and the gates that make them. The carry
// into bit i + 1 is (x ^ c)(y ^ c) ^ c at bit i, where c is the carries into each bit.
static void carried(hash_bits_t* g, uint64_t x, uint64_t y, uint64_t sum, uint64_t mask) {
  if (g->products != NULL && mask != 0) {
    g->products(g->to, g->gate, y ^ sum, x ^ sum, mask);
  }
  put(g, REST, (x ^ y ^ sum) >> 1, mask, 1);
}

static uint64_t rotated(uint64_t word, uint32_t by) {
  return word >> by | word << (64 - by);
}

// One half of a mix on state words a, b, c and d: a += b + word, d = (d ^ a) >>> first,
// c += d, b = (b ^ c) >>> second. The circuit checks the first addition as words where `word`
// has a bit that is not a constant 0, and bit by bit, with a carry for each, where it has none.
// It checks the second bit by bit.
static void half(hash_bits_t* g, const uint8_t at[4], uint64_t word, const uint8_t* rotations,
                 const uint8_t* masks) {
  uint64_t* v = g->v;
  uint64_t a = v[at[0]], b = v[at[1]];
  uint64_t two = a + b, sum = two + word;
  put(g, WORDS, b, g->masks[masks[0]], 1);
  put(g, WORDS, a, g->masks[masks[1]], 1);
  put(g, WORDS, sum, g->masks[masks[2]], 0);
  // The two bits above the sum's 64.
  put(g, WORDS, (uint64_t)(two < a) + (sum < two), g->masks[masks[2]] & 3, 0);
  carried(g, a, b, two, g->masks[masks[3]]);
  v[at[0]] = sum;
  v[at[3]] = rotated(v[at[3]] ^ sum, rotations[0]);
  uint64_t c = v[at[2]], d = v[at[3]];
  carried(g, c, d, c + d, g->masks[masks[4]]);
  v[at[2]] = c + d;
  v[at[1]] = rotated(v[at[1]] ^ v[at[2]], rotations[1]);
}

// One hash: its input's bits, then what its additions take, then its digest.
static void hash(hash_bits_t* g, const uint8_t* input, uint32_t length) {
  uint64_t h[8];
  memcpy(h, IV, sizeof(h));
  h[0] ^= PARAMETERS[0];
  h[6] ^= PARAMETERS[1];
  h[7] ^= PARAMETERS[2];
  for (uint32_t i = 0; i < length; i++) {
    put(g, WORDS, input[i], 0xff, 0);
  }
  for (uint32_t done = 0; done < length;) {
    uint64_t block[16] = {0};
    uint32_t part = length - done < sizeof(block) ? length - done : sizeof(block);
    memcpy(block, input + done, part);
    done += part;
    memcpy(g->v, h, sizeof(h));
    memcpy(g->v + 8, IV, sizeof(IV));
    g->v[12] ^= done;
    if (done == length) {
      g->v[14] = ~g->v[14];
    }
    for (uint32_t i = 0; i < HASH_BITS_MIXES; i++) {
      const uint8_t* order = SIGMA[i / 8 % 10] + i % 8 * 2;
      const uint8_t* masks = g->kinds[*g->mix++];
      half(g, MIXED[i % 8], block[order[0]], ROTATIONS, masks);
      half(g, MIXED[i % 8], block[order[1]], ROTATIONS + 2, masks + HASH_BITS_WORDS / 2);
    }
    for (uint32_t i = 0; i < 8; i++) {
      h[i] ^= g->v[i] ^ g->v[i + 8];
    }
    explicit_bzero(block, sizeof(block));
  }
  for (uint32_t i = 0; i < 8; i++) {
    put(g, REST, h[i], ~(uint64_t)0, 1);
  }
  explicit_bzero(h, sizeof(h));
}

#include "hash_sites.h"

// Runs the four hashes of `input` for one of the two takers.
static void run(const hash_sites_t* sites, const uint8_t input[HASH_BITS_INPUT],
                hash_bits_put_t put, hash_products_put_t products, void* to) {
  // A table in the app's flash holds its parts' addresses as linked, which PIC turns into theirs
  // on the device.
  hash_bits_t g = {.masks = PIC(sites->masks),
                   .kinds = PIC(sites->kinds),
                   .mix = PIC(sites->mixes),
                   .put = put,
                   .products = products,
                   .to = to};
  memcpy(g.at, sites->start, sizeof(g.at));
  for (uint32_t i = 0; i < sizeof(LENGTHS); i++) {
    hash(&g, input, LENGTHS[i]);
    input += LENGTHS[i];
  }
  explicit_bzero(&g, sizeof(g));
}

void hash_bits_write(const hash_sites_t* sites, const uint8_t input[HASH_BITS_INPUT],
                     hash_bits_put_t put, void* to) {
  run(sites, input, put, NULL, to);
}

void hash_products_write(const hash_sites_t* sites, const uint8_t input[HASH_BITS_INPUT],
                         hash_products_put_t put, void* to) {
  run(sites, input, NULL, put, to);
}
