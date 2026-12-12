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
package tech.pegasys.web3signer.enclave.signer.channel;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

/**
 * A self-signed X.509 v3 certificate for an EC P-256 key, built by hand: the JDK has no public
 * certificate builder. TLS 1.3 peers such as rustls refuse older versions. The certificate only
 * carries the enclave's TLS key, which the host checks against the attestation document or a pinned
 * key, so it needs no extensions.
 */
final class SelfSignedCertificate {
  private static final int SEQUENCE = 0x30;
  private static final int SET = 0x31;
  private static final int INTEGER = 0x02;
  private static final int BIT_STRING = 0x03;
  private static final int UTF8_STRING = 0x0c;
  private static final int UTC_TIME = 0x17;

  /** {@code [0] EXPLICIT INTEGER 2}: the version field of a v3 certificate. */
  private static final byte[] VERSION_3 = {(byte) 0xa0, 0x03, 0x02, 0x01, 0x02};

  private static final int SERIAL_SIZE = 8;

  /** OID 1.2.840.10045.4.3.2, ecdsa-with-SHA256, with its tag and length. */
  private static final byte[] ECDSA_WITH_SHA256 = {
    0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x04, 0x03, 0x02
  };

  /** OID 2.5.4.3, commonName, with its tag and length. */
  private static final byte[] COMMON_NAME = {0x06, 0x03, 0x55, 0x04, 0x03};

  private static final String NOT_BEFORE = "250101000000Z";
  private static final String NOT_AFTER = "491231235959Z";

  private SelfSignedCertificate() {}

  static X509Certificate create(
      final KeyPair ecKeyPair, final SecureRandom random, final String commonName) {
    final byte[] algorithm = tlv(SEQUENCE, ECDSA_WITH_SHA256);
    final byte[] name =
        tlv(
            SEQUENCE,
            tlv(SET, tlv(SEQUENCE, COMMON_NAME, tlv(UTF8_STRING, commonName.getBytes(UTF_8)))));
    final byte[] validity =
        tlv(
            SEQUENCE,
            tlv(UTC_TIME, NOT_BEFORE.getBytes(US_ASCII)),
            tlv(UTC_TIME, NOT_AFTER.getBytes(US_ASCII)));
    final byte[] tbs =
        tlv(
            SEQUENCE,
            VERSION_3,
            tlv(INTEGER, serial(random)),
            algorithm,
            name,
            validity,
            name,
            ecKeyPair.getPublic().getEncoded());
    try {
      final Signature signer = Signature.getInstance("SHA256withECDSA");
      signer.initSign(ecKeyPair.getPrivate(), random);
      signer.update(tbs);
      final byte[] signature = signer.sign();
      final byte[] bits = new byte[signature.length + 1]; // no unused bits
      System.arraycopy(signature, 0, bits, 1, signature.length);
      final byte[] der = tlv(SEQUENCE, tbs, algorithm, tlv(BIT_STRING, bits));
      return (X509Certificate)
          CertificateFactory.getInstance("X.509")
              .generateCertificate(new ByteArrayInputStream(der));
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("Cannot create the channel certificate", e);
    }
  }

  /** 8 random bytes, top bit cleared, not all zero, as a minimal DER integer. */
  private static byte[] serial(final SecureRandom random) {
    final byte[] bytes = new byte[SERIAL_SIZE];
    BigInteger value;
    do {
      random.nextBytes(bytes);
      bytes[0] = (byte) (bytes[0] & 0x7f);
      value = new BigInteger(1, bytes);
    } while (value.signum() == 0);
    return value.toByteArray();
  }

  private static byte[] tlv(final int tag, final byte[]... contents) {
    final ByteArrayOutputStream content = new ByteArrayOutputStream();
    for (final byte[] part : contents) {
      content.writeBytes(part);
    }
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(tag);
    final int length = content.size();
    if (length < 0x80) {
      out.write(length);
    } else {
      final byte[] lengthBytes = BigInteger.valueOf(length).toByteArray();
      final int start = lengthBytes[0] == 0 ? 1 : 0;
      out.write(0x80 | (lengthBytes.length - start));
      out.write(lengthBytes, start, lengthBytes.length - start);
    }
    out.writeBytes(content.toByteArray());
    return out.toByteArray();
  }
}
