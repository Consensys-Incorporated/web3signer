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
import java.time.Clock;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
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
 * Once one is installed, the TLS handshake admits only the client certificates it accepts.
 *
 * <ul>
 *   <li>A <b>CA certificate</b> (key usage keyCertSign if key usage is present) accepts a client
 *       certificate that it issued directly, that is not a CA itself, with extended key usage
 *       clientAuth, key usage digitalSignature if key usage is present, and valid now.
 *   <li>Any other (<b>leaf</b>) certificate accepts a client certificate equal to it.
 * </ul>
 *
 * <p>The trust certificate itself must be valid at every check too. Validity is checked against the
 * enclave clock, which the Nitro hypervisor sets, read once per check, so that the trust
 * certificate and the client certificate are valid at the same instant. A key usage extension that
 * does not parse is refused, never taken as absent. Rejection reasons are fixed text: they reach
 * the host and the enclave log.
 */
public final class TrustCertificate {
  private static final int TAG_BITS = Protocol.TRUST_TAG_SIZE * 8;
  private static final int DIGITAL_SIGNATURE = 0;
  private static final int KEY_CERT_SIGN = 5;
  private static final String KEY_USAGE_OID = "2.5.29.15";

  private final AtomicReference<X509Certificate> installed = new AtomicReference<>();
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
   * @param client the client certificate of the connection that loads it: a trust certificate that
   *     does not accept it is refused, so that its provisioner can reconnect after the install
   * @return true when this call installed the certificate, false when it was installed already
   * @throws TrustRejectedException when the tag does not verify, the certificate does not parse, is
   *     not valid now, has a key usage that cannot be read, is a CA that may not sign certificates
   *     or does not accept {@code client}, or another certificate is installed
   */
  public boolean load(final SealedTrust sealed, final byte[] dek, final X509Certificate client)
      throws TrustRejectedException {
    final byte[] der = sealed.certificate();
    verifyTag(sealed.nonce(), sealed.tag(), der, dek);
    final X509Certificate certificate = parse(der);
    final Date now = now();
    final String invalid = validity(certificate, now);
    if (invalid != null) {
      throw new TrustRejectedException(invalid);
    }
    if (hasUnreadableKeyUsage(certificate)) {
      throw new TrustRejectedException("the trust certificate has a key usage that cannot be read");
    }
    final boolean ca = isCa(certificate);
    final boolean[] keyUsage = certificate.getKeyUsage();
    if (ca && keyUsage != null && !keyUsage[KEY_CERT_SIGN]) {
      throw new TrustRejectedException(
          "the trust certificate is a CA whose key usage does not allow certificate signing");
    }
    final X509Certificate current = installed.get();
    // Certificate.equals compares the DER encodings
    if (current != null && !current.equals(certificate)) {
      throw new TrustRejectedException("another trust certificate is installed");
    }
    final String rejection = rejection(certificate, client, now);
    if (rejection != null) {
      throw new TrustRejectedException(
          "the trust certificate does not accept the client certificate of this connection: "
              + rejection);
    }
    if (installed.compareAndSet(null, certificate)) {
      Log.info(
          "trust certificate installed: "
              + (ca ? "CA" : "leaf")
              + ", serial 0x"
              + certificate.getSerialNumber().toString(16)
              + ", valid until "
              + certificate.getNotAfter().toInstant());
      return true;
    }
    if (!installed.get().equals(certificate)) {
      throw new TrustRejectedException("another trust certificate is installed");
    }
    return false;
  }

  /**
   * Why the installed trust certificate does not accept {@code client}, or null when it does. With
   * no trust certificate installed every client is accepted.
   */
  public String rejection(final X509Certificate client) {
    final X509Certificate anchor = installed.get();
    return anchor == null ? null : rejection(anchor, client, now());
  }

  /**
   * Why {@code anchor} does not accept {@code client} at {@code now}, or null when it does. Both
   * certificates are checked at the same instant.
   */
  private String rejection(
      final X509Certificate anchor, final X509Certificate client, final Date now) {
    final String anchorInvalid = validity(anchor, now);
    if (anchorInvalid != null) {
      return anchorInvalid;
    }
    if (!isCa(anchor)) {
      return anchor.equals(client) ? null : "client certificate is not the trust certificate";
    }
    if (isCa(client)) {
      return "client certificate is a CA certificate";
    }
    if (!allowsClientAuthentication(client)) {
      return "client certificate does not allow TLS client authentication (extended key usage)";
    }
    if (hasUnreadableKeyUsage(client)) {
      return "client certificate has a key usage that cannot be read";
    }
    final boolean[] keyUsage = client.getKeyUsage();
    if (keyUsage != null && !keyUsage[DIGITAL_SIGNATURE]) {
      return "client certificate key usage does not allow digital signatures";
    }
    try {
      client.checkValidity(now);
    } catch (final CertificateExpiredException e) {
      return "client certificate has expired";
    } catch (final CertificateNotYetValidException e) {
      return "client certificate is not valid yet";
    }
    if (!issuedBy(client, anchor, now)) {
      return "client certificate is not issued by the trust certificate";
    }
    return null;
  }

  private Date now() {
    return Date.from(clock.instant());
  }

  private static boolean isCa(final X509Certificate certificate) {
    return certificate.getBasicConstraints() >= 0;
  }

  /**
   * Whether {@code certificate} has a key usage extension that the JDK could not parse: {@link
   * X509Certificate#getKeyUsage} then returns null, as for no extension at all.
   */
  private static boolean hasUnreadableKeyUsage(final X509Certificate certificate) {
    return certificate.getKeyUsage() == null
        && certificate.getExtensionValue(KEY_USAGE_OID) != null;
  }

  /** Why the trust certificate is not valid at {@code now}, or null when it is. */
  private static String validity(final X509Certificate trust, final Date now) {
    try {
      trust.checkValidity(now);
      return null;
    } catch (final CertificateExpiredException e) {
      return "the trust certificate has expired";
    } catch (final CertificateNotYetValidException e) {
      return "the trust certificate is not valid yet";
    }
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
  private static boolean issuedBy(
      final X509Certificate certificate, final X509Certificate ca, final Date now) {
    try {
      final PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
      parameters.setRevocationEnabled(false);
      parameters.setDate(now);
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
