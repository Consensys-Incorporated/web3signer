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
 * <p>Every item starts with a byte that holds its major type in the top three bits and the
 * additional information below them (RFC 8949 section 3). For the types here the additional
 * information is the length itself when it is below {@link #ONE_BYTE}, and otherwise says that the
 * length follows in 1, 2 or 4 bytes, big endian.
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
  static byte[] attestationRequest(
      final byte[] userData, final byte[] nonce, final byte[] publicKey) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(MAJOR_MAP | 1);
    text(out, "Attestation");
    out.write(MAJOR_MAP | 3);
    text(out, "user_data");
    bytesOrNull(out, userData);
    text(out, "nonce");
    bytesOrNull(out, nonce);
    text(out, "public_key");
    bytesOrNull(out, publicKey);
    return out.toByteArray();
  }

  private static void text(final ByteArrayOutputStream out, final String value) {
    final byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
    header(out, MAJOR_TEXT, bytes.length);
    out.writeBytes(bytes);
  }

  private static void bytesOrNull(final ByteArrayOutputStream out, final byte[] value) {
    if (value == null) {
      out.write(NULL);
      return;
    }
    header(out, MAJOR_BYTES, value.length);
    out.writeBytes(value);
  }

  private static void header(final ByteArrayOutputStream out, final int major, final int length) {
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
  static byte[] attestationDocument(final byte[] response) throws NsmException {
    final Reader reader = new Reader(response);
    try {
      reader.map(1);
      final String kind = reader.text();
      if (kind.equals("Error")) {
        throw new NsmException("NSM error " + reader.text());
      }
      if (!kind.equals("Attestation")) {
        throw new NsmException(UNEXPECTED);
      }
      reader.map(1);
      reader.key("document");
      final byte[] document = reader.bytes();
      reader.end();
      return document;
    } catch (final BufferUnderflowException e) {
      throw new NsmException("truncated NSM response");
    }
  }

  /** Reads items from a response, each call checking what it reads. */
  private static final class Reader {
    private final ByteBuffer buffer;

    Reader(final byte[] response) {
      buffer = ByteBuffer.wrap(response); // big endian, as CBOR is
    }

    /** Reads a header of the given major type and returns its length argument. */
    private int length(final int major) throws NsmException {
      final int head = buffer.get() & 0xff;
      if ((head & MAJOR_MASK) != major) {
        throw new NsmException(UNEXPECTED);
      }
      final int info = head & INFO_MASK;
      final long length;
      switch (info) {
        case ONE_BYTE -> length = buffer.get() & 0xffL;
        case TWO_BYTES -> length = buffer.getShort() & 0xffffL;
        case FOUR_BYTES -> length = buffer.getInt() & 0xffffffffL;
        default -> {
          if (info > ONE_BYTE) {
            throw new NsmException("unsupported CBOR length in NSM response");
          }
          length = info;
        }
      }
      if (length > buffer.remaining()) {
        throw new NsmException("truncated NSM response");
      }
      return (int) length;
    }

    /** Reads the header of a map that has exactly {@code entries} entries. */
    void map(final int entries) throws NsmException {
      if (length(MAJOR_MAP) != entries) {
        throw new NsmException(UNEXPECTED);
      }
    }

    String text() throws NsmException {
      final byte[] value = new byte[length(MAJOR_TEXT)];
      buffer.get(value);
      return new String(value, StandardCharsets.UTF_8);
    }

    /** Reads a text string that must be {@code expected}. */
    void key(final String expected) throws NsmException {
      if (!text().equals(expected)) {
        throw new NsmException(UNEXPECTED);
      }
    }

    byte[] bytes() throws NsmException {
      final byte[] value = new byte[length(MAJOR_BYTES)];
      buffer.get(value);
      return value;
    }

    /** Requires that the whole response has been read. */
    void end() throws NsmException {
      if (buffer.hasRemaining()) {
        throw new NsmException(UNEXPECTED);
      }
    }
  }
}
