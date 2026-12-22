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

import tech.pegasys.web3signer.enclave.protocol.BorrowedAesKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.Log;
import tech.pegasys.web3signer.enclave.transport.TrustRules;

import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The trust certificate of the key bundle: it decides which TLS clients may use the keys.
 *
 * <p>It travels in the bundle, authenticated by an AES-256-GCM tag under the bundle's data key, so
 * only whoever sealed the keys chooses it. The first certificate that {@link #load} verifies is
 * installed until the enclave restarts; the same certificate again is accepted, any other refused.
 * Once one is installed, the TLS handshake admits only the client chains it accepts, by the {@link
 * TrustRules}: the JDK's PKIX rules with the trust certificate as the only anchor, and the trust
 * certificate valid on the enclave clock, which the Nitro hypervisor sets. Rejection reasons reach
 * the host and the enclave log, as printable ASCII.
 */
public final class TrustCertificate {
  private static final int TAG_BITS = Protocol.TRUST_TAG_SIZE * 8;

  private final AtomicReference<TrustRules> installed = new AtomicReference<>();
  private final Clock clock;

  /** Checks validity on the system clock. */
  public TrustCertificate() {
    this(Clock.systemUTC());
  }

  /** Checks validity on {@code clock}. */
  TrustCertificate(final Clock clock) {
    this.clock = clock;
  }

  public boolean isInstalled() {
    return installed.get() != null;
  }

  /**
   * Verifies {@code sealed} under {@code dek} and installs its certificate, unless it is installed
   * already.
   *
   * @param clientChain the client chain of the connection that loads it: a trust certificate that
   *     does not accept it is refused, so that the connection that installs it can stay trusted
   * @return true when this call installed the certificate, false when it was installed already
   * @throws TrustRejectedException when the tag does not verify, the certificate does not parse, is
   *     not valid now or does not accept {@code clientChain}, or another certificate is installed
   */
  public boolean load(
      final SealedTrust sealed, final byte[] dek, final X509Certificate[] clientChain)
      throws TrustRejectedException {
    final byte[] der = sealed.certificate();
    verifyTag(sealed.nonce(), sealed.tag(), der, dek);
    final X509Certificate certificate = parse(der);
    final Instant now = clock.instant();
    final String invalid = TrustRules.validity(certificate, now);
    if (invalid != null) {
      throw new TrustRejectedException(invalid);
    }
    final TrustRules current = installed.get();
    // Certificate.equals compares the DER encodings
    if (current != null && !current.trust().equals(certificate)) {
      throw new TrustRejectedException("another trust certificate is installed");
    }
    final TrustRules rules = current != null ? current : new TrustRules(certificate);
    final String rejection = rules.clientRejection(clientChain, now);
    if (rejection != null) {
      throw new TrustRejectedException(
          "the trust certificate does not accept the client certificate of this connection: "
              + rejection);
    }
    if (installed.compareAndSet(null, rules)) {
      Log.info(
          "trust certificate installed: "
              + (certificate.getBasicConstraints() >= 0 ? "CA" : "not a CA")
              + ", serial 0x"
              + certificate.getSerialNumber().toString(16)
              + ", valid until "
              + certificate.getNotAfter().toInstant());
      return true;
    }
    if (!installed.get().trust().equals(certificate)) {
      throw new TrustRejectedException("another trust certificate is installed");
    }
    return false;
  }

  /**
   * Why the installed trust certificate does not accept {@code clientChain}, or null when it does.
   * With no trust certificate installed every client is accepted.
   */
  public String rejection(final X509Certificate[] clientChain) {
    final TrustRules rules = installed.get();
    return rules == null ? null : rules.clientRejection(clientChain, clock.instant());
  }

  private static void verifyTag(
      final byte[] nonce, final byte[] tag, final byte[] der, final byte[] dek)
      throws TrustRejectedException {
    final Cipher gcm;
    try {
      gcm = Cipher.getInstance("AES/GCM/NoPadding");
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("AES/GCM/NoPadding is not available", e);
    }
    try {
      gcm.init(Cipher.DECRYPT_MODE, new BorrowedAesKey(dek), new GCMParameterSpec(TAG_BITS, nonce));
      gcm.updateAAD(SealedTrust.additionalData(der));
      gcm.doFinal(tag);
    } catch (final AEADBadTagException e) {
      throw new TrustRejectedException("the trust certificate is not sealed under this data key");
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("AES-GCM failed", e);
    } finally {
      clear(gcm, nonce);
    }
  }

  /** Replaces the data key in the cipher by a zero key, as the other users of the data key do. */
  private static void clear(final Cipher gcm, final byte[] nonce) {
    try {
      gcm.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(new byte[Protocol.DEK_SIZE], "AES"),
          new GCMParameterSpec(TAG_BITS, nonce));
    } catch (final GeneralSecurityException | RuntimeException e) {
      Log.warn("could not clear the cipher state");
    }
  }

  /** Parses exactly one DER certificate: no trailing bytes, no PEM, no other encoding. */
  private static X509Certificate parse(final byte[] der) throws TrustRejectedException {
    final X509Certificate certificate;
    final byte[] encoded;
    try {
      certificate =
          (X509Certificate)
              CertificateFactory.getInstance("X.509")
                  .generateCertificate(new ByteArrayInputStream(der));
      encoded = certificate.getEncoded();
    } catch (final CertificateException | RuntimeException e) {
      throw new TrustRejectedException("the trust certificate does not parse");
    }
    if (!Arrays.equals(encoded, der)) {
      throw new TrustRejectedException("the trust certificate is not exactly one DER certificate");
    }
    return certificate;
  }

  /** The trust certificate was not installed. The message is fixed text. */
  public static final class TrustRejectedException extends Exception {
    private static final long serialVersionUID = 1L;

    TrustRejectedException(final String message) {
      super(message, null, false, false);
    }
  }
}
