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
package tech.pegasys.web3signer.enclave.signer.aws;

import java.io.ByteArrayOutputStream;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * The few CBOR shapes the Nitro Security Module interface needs: map headers, text strings, byte
 * strings and null. Encodes the attestation request and decodes its response.
 *
 * <p>Lengths use the inline, 1-, 2- or 4-byte forms of RFC 8949 section 3.
 */
final class NsmCbor {
  private static final int MAJOR_MASK = 0xe0;
  private static final int MAJOR_BYTES = 0x40;
  private static final int MAJOR_TEXT = 0x60;
  private static final int MAJOR_MAP = 0xa0;
  private static final int INFO_MASK = 0x1f;
  private static final int ONE_BYTE = 24;
  private static final int TWO_BYTES = 25;
  private static final int FOUR_BYTES = 26;
  private static final int MAX_ONE_BYTE = 0xff;
  private static final int MAX_TWO_BYTES = 0xffff;
  private static final int NULL = 0xf6;

  private static final String UNEXPECTED = "unexpected NSM response";

  private NsmCbor() {}

  /** The NSM answered with an error, or the response is not in the expected form. */
  static final class NsmException extends Exception {
    private static final long serialVersionUID = 1L;

    NsmException(final String message) {
      super(message);
    }
  }

  /**
   * {@code {"Attestation": {"user_data": u, "nonce": n, "public_key": k}}}, keys in that order; a
   * null argument is encoded as CBOR null.
   */
  static byte[] encodeAttestationRequest(
      final byte[] userData, final byte[] nonce, final byte[] publicKey) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(MAJOR_MAP | 1);
    writeText(out, "Attestation");
    out.write(MAJOR_MAP | 3);
    writeText(out, "user_data");
    writeBytesOrNull(out, userData);
    writeText(out, "nonce");
    writeBytesOrNull(out, nonce);
    writeText(out, "public_key");
    writeBytesOrNull(out, publicKey);
    return out.toByteArray();
  }

  private static void writeText(final ByteArrayOutputStream out, final String value) {
    final byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
    writeHead(out, MAJOR_TEXT, bytes.length);
    out.writeBytes(bytes);
  }

  private static void writeBytesOrNull(final ByteArrayOutputStream out, final byte[] value) {
    if (value == null) {
      out.write(NULL);
      return;
    }
    writeHead(out, MAJOR_BYTES, value.length);
    out.writeBytes(value);
  }

  /** Writes the head of an item: its major type and its length, in the shortest form. */
  private static void writeHead(
      final ByteArrayOutputStream out, final int major, final int length) {
    if (length < ONE_BYTE) {
      out.write(major | length);
    } else if (length <= MAX_ONE_BYTE) {
      out.write(major | ONE_BYTE);
      out.write(length);
    } else if (length <= MAX_TWO_BYTES) {
      out.write(major | TWO_BYTES);
      out.write(length >>> 8);
      out.write(length);
    } else {
      out.write(major | FOUR_BYTES);
      out.write(length >>> 24);
      out.write(length >>> 16);
      out.write(length >>> 8);
      out.write(length);
    }
  }

  /**
   * Returns the document of {@code {"Attestation": {"document": <bytes>}}}. Throws with the error
   * name for {@code {"Error": <text>}}.
   */
  static byte[] decodeAttestationResponse(final byte[] response) throws NsmException {
    final Reader reader = new Reader(response);
    try {
      reader.verifyMap(1);
      final String kind = reader.text();
      if (kind.equals("Error")) {
        throw new NsmException("NSM error " + reader.text());
      }
      if (!kind.equals("Attestation")) {
        throw new NsmException(UNEXPECTED);
      }
      reader.verifyMap(1);
      reader.verifyKey("document");
      final byte[] document = reader.bytes();
      reader.verifyEnd();
      return document;
    } catch (final BufferUnderflowException e) {
      throw new NsmException("truncated NSM response");
    }
  }

  /**
   * Reads items from a response. The {@code verify} methods only check what comes next and throw;
   * {@code text} and {@code bytes} return what they read.
   */
  private static final class Reader {
    private final ByteBuffer buffer;

    Reader(final byte[] response) {
      buffer = ByteBuffer.wrap(response); // big endian, as CBOR is
    }

    /**
     * Reads the head of an item of the given major type and returns its argument: the length of a
     * string, or the number of entries of a map.
     */
    private int head(final int major) throws NsmException {
      final int first = buffer.get() & 0xff;
      if ((first & MAJOR_MASK) != major) {
        throw new NsmException(UNEXPECTED);
      }
      final int info = first & INFO_MASK;
      final long argument;
      switch (info) {
        case ONE_BYTE -> argument = buffer.get() & 0xffL;
        case TWO_BYTES -> argument = buffer.getShort() & 0xffffL;
        case FOUR_BYTES -> argument = buffer.getInt() & 0xffffffffL;
        default -> {
          if (info > ONE_BYTE) {
            throw new NsmException("unsupported CBOR length in NSM response");
          }
          argument = info;
        }
      }
      if (argument > buffer.remaining()) {
        throw new NsmException("truncated NSM response");
      }
      return (int) argument;
    }

    /**
     * Checks that a map with exactly {@code entries} entries comes next, and moves past its head.
     */
    void verifyMap(final int entries) throws NsmException {
      if (head(MAJOR_MAP) != entries) {
        throw new NsmException(UNEXPECTED);
      }
    }

    String text() throws NsmException {
      final byte[] value = new byte[head(MAJOR_TEXT)];
      buffer.get(value);
      return new String(value, StandardCharsets.UTF_8);
    }

    /** Checks that the text string {@code expected} comes next, and moves past it. */
    void verifyKey(final String expected) throws NsmException {
      if (!text().equals(expected)) {
        throw new NsmException(UNEXPECTED);
      }
    }

    byte[] bytes() throws NsmException {
      final byte[] value = new byte[head(MAJOR_BYTES)];
      buffer.get(value);
      return value;
    }

    /** Checks that the whole response has been read. */
    void verifyEnd() throws NsmException {
      if (buffer.hasRemaining()) {
        throw new NsmException(UNEXPECTED);
      }
    }
  }
}
