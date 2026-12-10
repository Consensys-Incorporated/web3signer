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

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

/**
 * The {@code nonce} and {@code user_data} of an AWS Nitro attestation document, a COSE_Sign1
 * structure in CBOR: an optional tag 18, then an array of the protected header ({@code bstr}), the
 * unprotected header (a map), the payload ({@code bstr}) and the signature ({@code bstr}). The
 * payload is a map with text keys.
 *
 * <p>The signature and the certificate chain are not checked: these are the bytes that AWS KMS
 * verified before it released the data key ("AWS KMS verifies that the attestation document came
 * from a valid source"). Supports the CBOR that such documents use: unsigned integers, byte
 * strings, text strings in valid UTF-8, arrays, maps, tags and the simple values false, true, null
 * and undefined, at most 8 levels of nesting, and definite lengths except for the payload map,
 * which the Nitro hypervisor writes with an indefinite length.
 */
final class AttestationDocument {
  private static final int MAX_DEPTH = 8;
  private static final int COSE_SIGN1_TAG = 18;

  private static final int UNSIGNED = 0;
  private static final int BYTES = 2;
  private static final int TEXT = 3;
  private static final int ARRAY = 4;
  private static final int MAP = 5;
  private static final int TAG = 6;
  private static final int SIMPLE = 7;
  private static final int FALSE = 20;
  private static final int UNDEFINED = 23;
  private static final int NULL = 22;
  private static final int INDEFINITE_LENGTH_MAP = 0xbf;
  private static final int BREAK = 0xff;

  private final byte[] nonce;
  private final byte[] userData;

  private AttestationDocument(final byte[] nonce, final byte[] userData) {
    this.nonce = nonce;
    this.userData = userData;
  }

  /**
   * Reads {@code nonce} and {@code user_data} from a COSE_Sign1 attestation document.
   *
   * @throws IllegalArgumentException when it is not such a document in the supported CBOR
   */
  static AttestationDocument parse(final byte[] coseSign1) {
    final Reader document = new Reader(coseSign1);
    Head head = document.head();
    if (head.major() == TAG) {
      if (head.value() != COSE_SIGN1_TAG) {
        throw invalid("unexpected type");
      }
      head = document.head();
    }
    if (head.major() != ARRAY || head.value() != 4) {
      throw invalid("unexpected type");
    }
    document.bytes(); // protected header
    final Head unprotected = document.head();
    if (unprotected.major() != MAP) {
      throw invalid("unexpected type");
    }
    document.skipContent(unprotected, 1);
    final byte[] payload = document.bytes();
    document.bytes(); // signature
    document.requireEnd();
    return parsePayload(new Reader(payload));
  }

  private static AttestationDocument parsePayload(final Reader payload) {
    final boolean indefinite = payload.skipIf(INDEFINITE_LENGTH_MAP);
    final long entries;
    if (indefinite) {
      entries = -1;
    } else {
      final Head map = payload.head();
      if (map.major() != MAP) {
        throw invalid("unexpected type");
      }
      entries = map.value();
    }
    final Set<String> keys = new HashSet<>();
    byte[] nonce = null;
    byte[] userData = null;
    for (long i = 0; indefinite ? !payload.skipIf(BREAK) : i != entries; i++) {
      final String key = payload.text();
      if (!keys.add(key)) {
        throw invalid("duplicate key");
      }
      switch (key) {
        case "nonce" -> nonce = payload.bytesOrNull();
        case "user_data" -> userData = payload.bytesOrNull();
        default -> payload.skip(1);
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

  /** Also for valid CBOR that this reader does not support, such as an indefinite length. */
  private static IllegalArgumentException invalid(final String reason) {
    return new IllegalArgumentException("Cannot read the attestation document: " + reason);
  }

  /** The initial byte of an item, with its argument: a value, a length or a count. */
  private record Head(int major, int info, long value) {}

  private static final class Reader {
    private final byte[] data;
    private int position;

    Reader(final byte[] data) {
      this.data = data;
    }

    Head head() {
      final int initial = next();
      final int major = initial >>> 5;
      final int info = initial & 0x1f;
      if (info == 31) {
        throw invalid("indefinite length");
      }
      if (info >= 28) {
        throw invalid("unexpected type");
      }
      final long value;
      if (info < 24) {
        value = info;
      } else {
        final int size = 1 << (info - 24);
        long argument = 0;
        for (int i = 0; i < size; i++) {
          argument = (argument << 8) | next();
        }
        value = argument;
      }
      return new Head(major, info, value);
    }

    /** Consumes the next byte when it is {@code value}; false at the end of the input. */
    boolean skipIf(final int value) {
      if (position < data.length && (data[position] & 0xff) == value) {
        position++;
        return true;
      }
      return false;
    }

    byte[] bytes() {
      final Head head = head();
      if (head.major() != BYTES) {
        throw invalid("unexpected type");
      }
      return take(head.value());
    }

    /** A byte string, or null for the CBOR {@code null}. */
    byte[] bytesOrNull() {
      final Head head = head();
      if (head.major() == SIMPLE && head.info() == NULL) {
        return null;
      }
      if (head.major() != BYTES) {
        throw invalid("unexpected type");
      }
      return take(head.value());
    }

    String text() {
      final Head head = head();
      if (head.major() != TEXT) {
        throw invalid("unexpected type");
      }
      return utf8(take(head.value()));
    }

    private static String utf8(final byte[] bytes) {
      try {
        // the decoder of a charset reports malformed input, where new String replaces it
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
      } catch (final CharacterCodingException e) {
        throw invalid("malformed UTF-8");
      }
    }

    /** Skips one item at nesting {@code depth}. */
    void skip(final int depth) {
      skipContent(head(), depth);
    }

    /** Skips what follows {@code head}, an item at nesting {@code depth}. */
    void skipContent(final Head head, final int depth) {
      if (depth > MAX_DEPTH) {
        throw invalid("nested deeper than " + MAX_DEPTH);
      }
      switch (head.major()) {
        case UNSIGNED -> {}
        case BYTES -> take(head.value());
        case TEXT -> utf8(take(head.value()));
        case ARRAY -> {
          // each item takes at least a byte, so a huge count runs out of input
          for (long i = 0; i != head.value(); i++) {
            skip(depth + 1);
          }
        }
        case MAP -> {
          for (long i = 0; i != head.value(); i++) {
            skip(depth + 1);
            skip(depth + 1);
          }
        }
        case TAG -> skip(depth + 1);
        case SIMPLE -> {
          if (head.info() < FALSE || head.info() > UNDEFINED) {
            throw invalid("unexpected type");
          }
        }
        default -> throw invalid("unexpected type");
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
      if (length < 0 || length > data.length - position) {
        throw invalid("truncated");
      }
      final byte[] taken = new byte[(int) length];
      System.arraycopy(data, position, taken, 0, taken.length);
      position += taken.length;
      return taken;
    }
  }
}
