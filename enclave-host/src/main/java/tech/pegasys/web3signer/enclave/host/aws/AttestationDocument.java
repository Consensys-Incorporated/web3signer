/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.enclave.host.aws;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

/**
 * The {@code nonce} and {@code user_data} of an AWS Nitro attestation document, as AWS specifies it
 * in attestation_process.md of aws-nitro-enclaves-nsm-api: a COSE_Sign1 structure, tagged with 18
 * or not, that is an array of the protected header ({@code bstr}), the unprotected header (a map),
 * the payload ({@code bstr}) and the signature ({@code bstr}). The payload is a map.
 *
 * <p>Reads the structure in any well-formed CBOR encoding, since the specification fixes none: the
 * Nitro hypervisor, for one, writes the payload map with an indefinite length. Items may nest at
 * most {@value #MAX_DEPTH} levels deep, which only bounds the recursion. Fields other than {@code
 * nonce} and {@code user_data}, including any that AWS adds, are skipped unread. Those two must be
 * byte strings; null, which the hypervisor writes for an empty field although the specification
 * forbids it, counts as absent, like a missing field. Text keys are compared as bytes: no text is
 * decoded. A duplicate text key in the payload map is refused, as RFC 8949 counts such a map
 * invalid; maps that are skipped unread are not checked.
 *
 * <p>Nothing else is validated, and neither are the signature and the certificate chain: these are
 * the bytes that AWS KMS verified before it released the data key ("AWS KMS verifies that the
 * attestation document came from a valid source").
 */
final class AttestationDocument {
  // the specification needs 3 levels; the limit only bounds the recursion
  private static final int MAX_DEPTH = 32;
  private static final int COSE_SIGN1_TAG = 18;

  private static final int UNSIGNED = 0;
  private static final int NEGATIVE = 1;
  private static final int BYTES = 2;
  private static final int TEXT = 3;
  private static final int ARRAY = 4;
  private static final int MAP = 5;
  private static final int TAG = 6;
  private static final int SIMPLE = 7;
  private static final int NULL = 22;
  private static final int INDEFINITE = 31;
  private static final int BREAK = 0xff;

  private static final byte[] NONCE_KEY = "nonce".getBytes(StandardCharsets.UTF_8);
  private static final byte[] USER_DATA_KEY = "user_data".getBytes(StandardCharsets.UTF_8);

  private final byte[] nonce;
  private final byte[] userData;

  private AttestationDocument(final byte[] nonce, final byte[] userData) {
    this.nonce = nonce;
    this.userData = userData;
  }

  /**
   * Reads {@code nonce} and {@code user_data} from a COSE_Sign1 attestation document.
   *
   * @throws IllegalArgumentException when it is not such a document in well-formed CBOR, nests
   *     deeper than {@value #MAX_DEPTH} levels, or repeats a key of its payload map
   */
  static AttestationDocument parse(final byte[] coseSign1) {
    final Reader document = new Reader(coseSign1);
    Head sign1 = document.item();
    // the tag is a level of nesting, as anywhere else
    int sign1Depth = 0;
    if (sign1.major() == TAG) {
      if (sign1.value() != COSE_SIGN1_TAG) {
        throw invalid("unexpected type");
      }
      sign1 = document.item();
      sign1Depth = 1;
    }
    if (sign1.major() != ARRAY) {
      throw invalid("unexpected type");
    }
    document.requireNext(sign1, 0);
    document.bytes(); // protected header
    document.requireNext(sign1, 1);
    final Head unprotected = document.item();
    if (unprotected.major() != MAP) {
      throw invalid("unexpected type");
    }
    document.skipContent(unprotected, sign1Depth + 1);
    document.requireNext(sign1, 2);
    final byte[] payload = document.bytes();
    document.requireNext(sign1, 3);
    document.bytes(); // signature
    if (document.hasNext(sign1, 4)) {
      throw invalid("unexpected type");
    }
    document.requireEnd();
    return parsePayload(new Reader(payload));
  }

  private static AttestationDocument parsePayload(final Reader payload) {
    final Head map = payload.item();
    if (map.major() != MAP) {
      throw invalid("unexpected type");
    }
    // text keys compared by their bytes, which need no decoding
    final Set<String> keys = new HashSet<>();
    byte[] nonce = null;
    byte[] userData = null;
    for (long i = 0; payload.hasNext(map, i); i++) {
      final Head keyHead = payload.item();
      if (keyHead.major() != TEXT) {
        payload.skipContent(keyHead, 1);
        payload.skip(1);
        continue;
      }
      final byte[] key = payload.stringContent(keyHead);
      if (!keys.add(new String(key, StandardCharsets.ISO_8859_1))) {
        throw invalid("duplicate key");
      }
      if (Arrays.equals(key, NONCE_KEY)) {
        nonce = payload.bytesOrNull();
      } else if (Arrays.equals(key, USER_DATA_KEY)) {
        userData = payload.bytesOrNull();
      } else {
        payload.skip(1);
      }
    }
    payload.requireEnd();
    return new AttestationDocument(nonce, userData);
  }

  /** The nonce the document carries; empty when it carries none or null. */
  Optional<byte[]> nonce() {
    return Optional.ofNullable(nonce).map(byte[]::clone);
  }

  /** The user data the document carries; empty when it carries none or null. */
  Optional<byte[]> userData() {
    return Optional.ofNullable(userData).map(byte[]::clone);
  }

  private static IllegalArgumentException invalid(final String reason) {
    return new IllegalArgumentException("Cannot read the attestation document: " + reason);
  }

  /**
   * The initial byte of an item, with its argument: a value, a length or a count. An indefinite
   * length has no argument.
   */
  private record Head(int major, int info, long value) {
    boolean indefinite() {
      return info == INDEFINITE;
    }
  }

  private static final class Reader {
    private final byte[] data;
    private int position;

    Reader(final byte[] data) {
      this.data = data;
    }

    /** The head of the next item; a break, which ends an indefinite length, is not an item. */
    Head item() {
      final Head head = head();
      if (head.major() == SIMPLE && head.indefinite()) {
        throw invalid("unexpected break");
      }
      return head;
    }

    private Head head() {
      final int initial = next();
      final int major = initial >>> 5;
      final int info = initial & 0x1f;
      if (info >= 28 && info <= 30) {
        throw invalid("malformed");
      }
      if (info == INDEFINITE) {
        // strings, arrays and maps, and the break; integers and tags have no indefinite length
        if (major == UNSIGNED || major == NEGATIVE || major == TAG) {
          throw invalid("malformed");
        }
        return new Head(major, info, 0);
      }
      long value = info;
      if (info >= 24) {
        // 1, 2, 4 or 8 bytes; a value above 2^63 is negative here, and too long for any input
        value = 0;
        for (int i = 0; i < 1 << (info - 24); i++) {
          value = (value << 8) | next();
        }
      }
      // RFC 8949, section 3.3: a simple value below 32 in a following byte is not well-formed
      if (major == SIMPLE && info == 24 && value < 32) {
        throw invalid("malformed");
      }
      return new Head(major, info, value);
    }

    /**
     * Whether the array or map {@code container} has an item at {@code index}; for an indefinite
     * length, consumes the break that ends it.
     */
    boolean hasNext(final Head container, final long index) {
      if (container.indefinite()) {
        if (position >= data.length) {
          throw invalid("truncated");
        }
        return !skipIf(BREAK);
      }
      return Long.compareUnsigned(index, container.value()) < 0;
    }

    void requireNext(final Head container, final long index) {
      if (!hasNext(container, index)) {
        throw invalid("unexpected type");
      }
    }

    private boolean skipIf(final int value) {
      if (position < data.length && (data[position] & 0xff) == value) {
        position++;
        return true;
      }
      return false;
    }

    byte[] bytes() {
      final Head head = item();
      if (head.major() != BYTES) {
        throw invalid("unexpected type");
      }
      return stringContent(head);
    }

    /** A byte string, or null for the CBOR {@code null}. */
    byte[] bytesOrNull() {
      final Head head = item();
      if (head.major() == SIMPLE && head.info() == NULL) {
        return null;
      }
      if (head.major() != BYTES) {
        throw invalid("unexpected type");
      }
      return stringContent(head);
    }

    /** The bytes of the byte or text string {@code head}, joined from its chunks if indefinite. */
    byte[] stringContent(final Head head) {
      if (!head.indefinite()) {
        return take(head.value());
      }
      final ByteArrayOutputStream joined = new ByteArrayOutputStream();
      while (!skipIf(BREAK)) {
        joined.writeBytes(take(chunk(head).value()));
      }
      return joined.toByteArray();
    }

    /** A chunk of the indefinite-length string {@code head}: a definite string of its type. */
    private Head chunk(final Head head) {
      final Head chunk = item();
      if (chunk.major() != head.major() || chunk.indefinite()) {
        throw invalid("malformed");
      }
      return chunk;
    }

    /** Skips one item at nesting {@code depth}. */
    void skip(final int depth) {
      skipContent(item(), depth);
    }

    /** Skips what follows {@code head}, an item at nesting {@code depth}. */
    void skipContent(final Head head, final int depth) {
      if (depth > MAX_DEPTH) {
        throw invalid("nested deeper than " + MAX_DEPTH);
      }
      switch (head.major()) {
        case UNSIGNED, NEGATIVE, SIMPLE -> {
          // the head holds the whole item, floats included
        }
        case BYTES, TEXT -> {
          if (!head.indefinite()) {
            advance(head.value());
          } else {
            while (!skipIf(BREAK)) {
              advance(chunk(head).value());
            }
          }
        }
        case ARRAY -> {
          // each item takes at least a byte, so a huge count runs out of input
          for (long i = 0; hasNext(head, i); i++) {
            skip(depth + 1);
          }
        }
        case MAP -> {
          for (long i = 0; hasNext(head, i); i++) {
            skip(depth + 1);
            skip(depth + 1);
          }
        }
        case TAG -> skip(depth + 1);
        default -> throw new IllegalStateException("CBOR has 8 major types");
      }
    }

    void requireEnd() {
      if (position != data.length) {
        throw invalid("trailing bytes");
      }
    }

    private int next() {
      if (position >= data.length) {
        throw invalid("truncated");
      }
      return data[position++] & 0xff;
    }

    /** The next {@code length} bytes; a length past the end, or above 2^63, is truncated. */
    private byte[] take(final long length) {
      final int start = position;
      advance(length);
      return Arrays.copyOfRange(data, start, position);
    }

    private void advance(final long length) {
      if (length < 0 || length > data.length - position) {
        throw invalid("truncated");
      }
      position += (int) length;
    }
  }
}
