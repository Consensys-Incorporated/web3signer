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
import tech.pegasys.web3signer.enclave.transport.Tls;

import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CertificateParsingException;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Optional;
import java.util.Set;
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
 *
 * <ul>
 *   <li>A <b>CA certificate</b> accepts a client certificate that it issued directly, with extended
 *       key usage clientAuth, key usage digitalSignature if key usage is present, and valid now.
 *   <li>Any other (<b>leaf</b>) certificate accepts a client certificate equal to it and valid now.
 * </ul>
 *
 * <p>Validity is checked against the enclave clock, which the Nitro hypervisor sets. Rejection
 * reasons are fixed text: they reach the host and the enclave log.
 */
public final class TrustCertificate {
  private static final int TAG_BITS = Protocol.TRUST_TAG_SIZE * 8;
  private static final int DIGITAL_SIGNATURE = 0;

  private final AtomicReference<X509Certificate> installed = new AtomicReference<>();

  public boolean isInstalled() {
    return installed.get() != null;
  }

  /**
   * Verifies {@code sealed} under {@code dek} and installs its certificate, unless another one is
   * installed.
   *
   * @throws TrustRejectedException when the tag does not verify, the certificate does not parse or
   *     is not valid now, or another certificate is installed
   */
  public void load(final SealedTrust sealed, final byte[] dek) throws TrustRejectedException {
    final byte[] der = sealed.certificate();
    verifyTag(sealed.nonce(), sealed.tag(), der, dek);
    final X509Certificate certificate = parse(der);
    try {
      certificate.checkValidity();
    } catch (final CertificateExpiredException e) {
      throw new TrustRejectedException("the trust certificate has expired");
    } catch (final CertificateNotYetValidException e) {
      throw new TrustRejectedException("the trust certificate is not valid yet");
    }
    if (installed.compareAndSet(null, certificate)) {
      final boolean ca = certificate.getBasicConstraints() >= 0;
      Log.info(
          "trust certificate installed: "
              + (ca ? "CA" : "leaf")
              + ", serial 0x"
              + certificate.getSerialNumber().toString(16)
              + ", valid until "
              + certificate.getNotAfter().toInstant());
      return;
    }
    // Certificate.equals compares the DER encodings
    if (!installed.get().equals(certificate)) {
      throw new TrustRejectedException("another trust certificate is installed");
    }
  }

  /**
   * Why the installed trust certificate does not accept {@code client}, or null when it does. With
   * no trust certificate installed every client is accepted.
   */
  public String rejection(final Optional<X509Certificate> client) {
    final X509Certificate anchor = installed.get();
    if (anchor == null) {
      return null;
    }
    if (client.isEmpty()) {
      return "no client certificate";
    }
    final X509Certificate certificate = client.get();
    final boolean ca = anchor.getBasicConstraints() >= 0;
    if (!ca && !anchor.equals(certificate)) {
      return "client certificate is not the trust certificate";
    }
    if (ca) {
      if (!allowsClientAuthentication(certificate)) {
        return "client certificate does not allow TLS client authentication (extended key usage)";
      }
      final boolean[] keyUsage = certificate.getKeyUsage();
      if (keyUsage != null && !keyUsage[DIGITAL_SIGNATURE]) {
        return "client certificate key usage does not allow digital signatures";
      }
    }
    try {
      certificate.checkValidity();
    } catch (final CertificateExpiredException e) {
      return "client certificate has expired";
    } catch (final CertificateNotYetValidException e) {
      return "client certificate is not valid yet";
    }
    if (ca && !issuedBy(certificate, anchor)) {
      return "client certificate is not issued by the trust certificate";
    }
    return null;
  }

  private static boolean allowsClientAuthentication(final X509Certificate certificate) {
    try {
      final List<String> usages = certificate.getExtendedKeyUsage();
      return usages != null && usages.contains(Tls.CLIENT_AUTH);
    } catch (final CertificateParsingException e) {
      return false;
    }
  }

  /** Whether {@code ca} issued {@code certificate} directly: a PKIX path of one under it. */
  private static boolean issuedBy(final X509Certificate certificate, final X509Certificate ca) {
    try {
      final PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
      parameters.setRevocationEnabled(false);
      CertPathValidator.getInstance("PKIX")
          .validate(
              CertificateFactory.getInstance("X.509").generateCertPath(List.of(certificate)),
              parameters);
      return true;
    } catch (final CertPathValidatorException | InvalidAlgorithmParameterException e) {
      return false;
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("PKIX validation is not available", e);
    }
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
      gcm.updateAAD(der);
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

  private static X509Certificate parse(final byte[] der) throws TrustRejectedException {
    try {
      return (X509Certificate)
          CertificateFactory.getInstance("X.509")
              .generateCertificate(new ByteArrayInputStream(der));
    } catch (final CertificateException | RuntimeException e) {
      throw new TrustRejectedException("the trust certificate does not parse");
    }
  }

  /** The trust certificate was not installed. The message is fixed text. */
  public static final class TrustRejectedException extends Exception {
    private static final long serialVersionUID = 1L;

    TrustRejectedException(final String message) {
      super(message, null, false, false);
    }
  }
}
