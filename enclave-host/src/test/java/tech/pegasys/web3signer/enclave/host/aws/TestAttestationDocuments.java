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

/**
 * Hand-built AWS Nitro attestation documents: COSE_Sign1 in CBOR, with the payload keys of the AWS
 * document spec. The signature and certificates are filler.
 */
final class TestAttestationDocuments {
  static final byte[] NULL = {(byte) 0xf6};

  private TestAttestationDocuments() {}

  static byte[] head(final int major, final long value) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    final int type = major << 5;
    if (value < 24) {
      out.write(type | (int) value);
    } else if (value < 0x100) {
      out.write(type | 24);
      out.write((int) value);
    } else if (value < 0x10000) {
      out.write(type | 25);
      out.write((int) (value >>> 8));
      out.write((int) value);
    } else if (value < 0x100000000L) {
      out.write(type | 26);
      for (int shift = 24; shift >= 0; shift -= 8) {
        out.write((int) (value >>> shift));
      }
    } else {
      out.write(type | 27);
      for (int shift = 56; shift >= 0; shift -= 8) {
        out.write((int) (value >>> shift));
      }
    }
    return out.toByteArray();
  }

  static byte[] concat(final byte[]... parts) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (final byte[] part : parts) {
      out.writeBytes(part);
    }
    return out.toByteArray();
  }

  static byte[] uint(final long value) {
    return head(0, value);
  }

  static byte[] bstr(final byte[] value) {
    return concat(head(2, value.length), value);
  }

  static byte[] tstr(final String value) {
    final byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
    return concat(head(3, utf8.length), utf8);
  }

  static byte[] array(final byte[]... items) {
    return concat(head(4, items.length), concat(items));
  }

  /** A map of {@code keysAndValues.length / 2} entries. */
  static byte[] map(final byte[]... keysAndValues) {
    return concat(head(5, keysAndValues.length / 2), concat(keysAndValues));
  }

  /** A map of indefinite length, ended by a break, as the Nitro hypervisor writes the payload. */
  static byte[] indefiniteMap(final byte[]... keysAndValues) {
    return concat(new byte[] {(byte) 0xbf}, concat(keysAndValues), new byte[] {(byte) 0xff});
  }

  static byte[] filled(final int size, final int value) {
    final byte[] bytes = new byte[size];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  /**
   * A payload with the AWS keys, an indefinite-length map like the Nitro hypervisor's; a null nonce
   * or user data is written as CBOR null.
   */
  static byte[] payload(final byte[] nonce, final byte[] userData) {
    return indefiniteMap(
        tstr("module_id"),
        tstr("i-0123456789abcdef0-enc0123456789abcdef"),
        tstr("timestamp"),
        uint(1_764_000_000_000L),
        tstr("digest"),
        tstr("SHA384"),
        tstr("pcrs"),
        map(
            uint(0), bstr(filled(48, 0)),
            uint(1), bstr(filled(48, 1)),
            uint(2), bstr(filled(48, 2)),
            uint(8), bstr(filled(48, 8))),
        tstr("certificate"),
        bstr(filled(640, 0x30)),
        tstr("cabundle"),
        array(bstr(filled(500, 0x31)), bstr(filled(600, 0x32))),
        tstr("public_key"),
        bstr(filled(294, 0x33)),
        tstr("user_data"),
        userData == null ? NULL : bstr(userData),
        tstr("nonce"),
        nonce == null ? NULL : bstr(nonce));
  }

  /** COSE_Sign1 around {@code payload}, with protected header {1: -35} (ES384). */
  static byte[] coseSign1(final byte[] payload, final boolean tagged) {
    final byte[] protectedHeader = {(byte) 0xa1, 0x01, 0x38, 0x22};
    final byte[] sign1 = array(bstr(protectedHeader), map(), bstr(payload), bstr(filled(96, 0x44)));
    return tagged ? concat(new byte[] {(byte) 0xd2}, sign1) : sign1;
  }

  static byte[] document(final byte[] nonce, final byte[] userData) {
    return coseSign1(payload(nonce, userData), true);
  }
}
